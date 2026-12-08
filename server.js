const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "database.sqlite");
const db = new sqlite3.Database(DB_PATH);

app.use(express.json({ limit: "30kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: path.dirname(DB_PATH) }),
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8 * 60 * 60 * 1000 }
}));

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL, account_no TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, balance REAL NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT UNIQUE NOT NULL,
    sender_id INTEGER, receiver_id INTEGER, amount REAL NOT NULL,
    note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  const adminUser = process.env.ADMIN_USERNAME || "admin";
  const adminPass = process.env.ADMIN_PASSWORD || "ChangeMe-123!";
  // Keep the administrator credentials synchronized with Render environment variables.
  // Older deployments may already contain the original ADMIN-000 row.
  bcrypt.hash(adminPass, 12).then((hash) => {
    db.get("SELECT id FROM users WHERE account_no = ?", ["ADMIN-000"], (err, row) => {
      if (err) return console.error("Admin lookup failed:", err.message);
      if (row) {
        db.run("UPDATE users SET username=?, password_hash=?, full_name=?, active=1 WHERE id=?",
          [adminUser, hash, "مدير النظام التجريبي", row.id], (updateErr) => {
            if (updateErr) console.error("Admin credential update failed:", updateErr.message);
            else console.log("Administrator credentials synchronized.");
          });
      } else {
        db.run("INSERT INTO users(username,full_name,account_no,password_hash,balance,active) VALUES(?,?,?,?,0,1)",
          [adminUser, "مدير النظام التجريبي", "ADMIN-000", hash], (insertErr) => {
            if (insertErr) console.error("Admin creation failed:", insertErr.message);
            else console.log("Administrator account created.");
          });
      }
    });
  }).catch((hashErr) => console.error("Admin password hashing failed:", hashErr.message));
});

// Serve the homepage from the repository root (no public/ folder required).
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.use(express.static(__dirname, { index: false, dotfiles: "deny" }));

function requireLogin(req,res,next){ if(!req.session.userId) return res.status(401).json({error:"سجل الدخول أولاً"}); next(); }
function requireAdmin(req,res,next){ if(!req.session.isAdmin) return res.status(403).json({error:"هذه العملية للمشرف فقط"}); next(); }
function validAmount(v){ const n=Number(v); return Number.isFinite(n) && n>0 && n<=100000000 ? n : null; }
function ref(){ return "SIM-" + Date.now().toString(36).toUpperCase() + "-" + crypto.randomBytes(3).toString("hex").toUpperCase(); }

app.post("/api/login", (req,res) => {
  const {username,password} = req.body || {};
  db.get("SELECT * FROM users WHERE username=?", [String(username||"")], async (e,u) => {
    if(e || !u || !u.active || !(await bcrypt.compare(String(password||""),u.password_hash)))
      return res.status(401).json({error:"اسم المستخدم أو كلمة المرور غير صحيحة"});
    req.session.userId=u.id; req.session.isAdmin=u.username===(process.env.ADMIN_USERNAME||"admin");
    res.json({ok:true});
  });
});
app.get("/api/me", requireLogin, (req,res) => {
  if(req.session.isAdmin) return res.json({role:"admin"});
  db.get("SELECT id,username,full_name,account_no,balance,active FROM users WHERE id=?", [req.session.userId], (e,u)=>{
    if(e||!u||!u.active) return res.status(401).json({error:"الحساب غير متاح"});
    res.json({role:"user",user:u});
  });
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.post("/api/admin/users",requireLogin,requireAdmin,async(req,res)=>{
  const b=req.body||{}; const opening=Number(b.opening_balance||0);
  if(!b.username||!b.full_name||!b.account_no||String(b.password||"").length<8||!Number.isFinite(opening)||opening<0)
    return res.status(400).json({error:"أكمل البيانات وتأكد من كلمة المرور والرصيد"});
  const hash=await bcrypt.hash(String(b.password),12);
  db.run("INSERT INTO users(username,full_name,account_no,password_hash,balance) VALUES(?,?,?,?,?)",
    [String(b.username),String(b.full_name),String(b.account_no),hash,opening],function(e){
      if(e) return res.status(400).json({error:"اسم المستخدم أو رقم الحساب مستخدم من قبل"});
      res.json({ok:true,id:this.lastID});
    });
});
app.get("/api/admin/users",requireLogin,requireAdmin,(req,res)=>{
  db.all("SELECT id,username,full_name,account_no,balance,active FROM users WHERE username<>? ORDER BY id DESC",
    [process.env.ADMIN_USERNAME||"admin"],(e,rows)=>res.json(rows||[]));
});
app.post("/api/admin/balance",requireLogin,requireAdmin,(req,res)=>{
  const {user_id,action,note}=req.body||{}; const amount=validAmount(req.body?.amount);
  if(!amount||!["credit","debit"].includes(action)) return res.status(400).json({error:"بيانات العملية غير صحيحة"});
  db.get("SELECT balance FROM users WHERE id=?",[user_id],(e,u)=>{
    if(e||!u) return res.status(404).json({error:"الحساب غير موجود"});
    if(action==="debit" && u.balance<amount) return res.status(400).json({error:"الرصيد التجريبي غير كافٍ"});
    const next=action==="credit"?u.balance+amount:u.balance-amount;
    db.run("UPDATE users SET balance=? WHERE id=?",[next,user_id],function(err){
      if(err) return res.status(500).json({error:"تعذر تحديث الرصيد"});
      db.run("INSERT INTO transactions(ref,sender_id,receiver_id,amount,note) VALUES(?,?,?,?,?)",
        [ref(),action==="debit"?user_id:null,action==="credit"?user_id:null,amount,String(note||"تعديل إداري تجريبي")],()=>res.json({ok:true,balance:next}));
    });
  });
});
app.post("/api/admin/status",requireLogin,requireAdmin,(req,res)=>{
  db.run("UPDATE users SET active=? WHERE id=?",[req.body.active?1:0,req.body.user_id],function(e){
    if(e||!this.changes) return res.status(404).json({error:"الحساب غير موجود"});
    res.json({ok:true});
  });
});
app.post("/api/transfer",requireLogin,(req,res)=>{
  if(req.session.isAdmin) return res.status(403).json({error:"استخدم حساباً تجريبياً للتحويل"});
  const amount=validAmount(req.body?.amount), account=String(req.body?.account_no||"");
  if(!amount||!account) return res.status(400).json({error:"أدخل رقم الحساب والمبلغ"});
  db.serialize(()=>{
    db.run("BEGIN IMMEDIATE");
    db.get("SELECT * FROM users WHERE id=? AND active=1",[req.session.userId],(e,sender)=>{
      if(e||!sender||sender.balance<amount){db.run("ROLLBACK");return res.status(400).json({error:"الرصيد التجريبي غير كافٍ أو الحساب غير متاح"});}
      db.get("SELECT * FROM users WHERE account_no=? AND active=1",[account],(err,receiver)=>{
        if(err||!receiver||receiver.id===sender.id){db.run("ROLLBACK");return res.status(400).json({error:"حساب المستفيد غير صحيح"});}
        db.run("UPDATE users SET balance=balance-? WHERE id=?",[amount,sender.id],(e1)=>{
          if(e1){db.run("ROLLBACK");return res.status(500).json({error:"تعذر إتمام المحاكاة"});}
          db.run("UPDATE users SET balance=balance+? WHERE id=?",[amount,receiver.id],(e2)=>{
            if(e2){db.run("ROLLBACK");return res.status(500).json({error:"تعذر إتمام المحاكاة"});}
            const transactionRef=ref();
            db.run("INSERT INTO transactions(ref,sender_id,receiver_id,amount,note) VALUES(?,?,?,?,?)",
              [transactionRef,sender.id,receiver.id,amount,String(req.body.note||"")],(e3)=>{
                if(e3){db.run("ROLLBACK");return res.status(500).json({error:"تعذر تسجيل العملية"});}
                db.run("COMMIT",()=>res.json({ok:true,ref:transactionRef,receiver:receiver.full_name,amount}));
              });
          });
        });
      });
    });
  });
});
app.get("/api/transactions",requireLogin,(req,res)=>{
  const sql=`SELECT t.ref,t.amount,t.note,t.created_at,
    s.full_name AS sender,r.full_name AS receiver
    FROM transactions t LEFT JOIN users s ON s.id=t.sender_id
    LEFT JOIN users r ON r.id=t.receiver_id
    ORDER BY t.id DESC LIMIT 100`;
  db.all(sql,[],(e,rows)=>res.json(rows||[]));
});

app.listen(PORT,()=>console.log(`DigiBank Simulator running on :${PORT}`));
