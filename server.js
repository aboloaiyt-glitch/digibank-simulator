const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const db = new Database(process.env.DB_FILE || "simulator.db");
const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "ChangeMe-123!";

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 full_name TEXT NOT NULL,
 account_no TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 balance REAL NOT NULL DEFAULT 0,
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS transactions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ref TEXT UNIQUE NOT NULL,
 from_user INTEGER,
 to_user INTEGER,
 amount REAL NOT NULL,
 note TEXT DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(from_user) REFERENCES users(id),
 FOREIGN KEY(to_user) REFERENCES users(id)
);
`);
app.use(express.json());
app.use(session({
 secret: process.env.SESSION_SECRET || "replace-this-session-secret-before-deploy",
 resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" }
}));
app.use(express.static(path.join(__dirname, "public")));

function auth(req,res,next) {
 if (!req.session.user) return res.status(401).json({error:"سجّل الدخول أولاً"});
 next();
}
function admin(req,res,next) {
 if (!req.session.user || req.session.user.role !== "admin") return res.status(403).json({error:"صلاحية المشرف مطلوبة"});
 next();
}
function safeUser(u) {
 return {id:u.id, username:u.username, full_name:u.full_name, account_no:u.account_no,
   balance:u.balance, active:!!u.active};
}
app.post("/api/login", async (req,res) => {
 const {username,password} = req.body || {};
 if (username === ADMIN_USER && password === ADMIN_PASS) {
   req.session.user = {role:"admin", username:ADMIN_USER};
   return res.json({role:"admin", username:ADMIN_USER});
 }
 const u = db.prepare("SELECT * FROM users WHERE username=?").get(String(username||""));
 if (!u || !u.active || !bcrypt.compareSync(String(password||""),u.password_hash))
   return res.status(401).json({error:"بيانات الدخول غير صحيحة أو الحساب موقوف"});
 req.session.user = {role:"user", id:u.id, username:u.username};
 res.json({role:"user", user:safeUser(u)});
});
app.post("/api/logout", (req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me", auth, (req,res)=>{
 if(req.session.user.role==="admin") return res.json(req.session.user);
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.user.id);
 if(!u || !u.active) return res.status(403).json({error:"الحساب موقوف"});
 res.json({role:"user",user:safeUser(u)});
});
app.get("/api/admin/users", admin, (req,res)=>{
 const rows=db.prepare("SELECT * FROM users ORDER BY id DESC").all();
 res.json(rows.map(safeUser));
});
app.post("/api/admin/users", admin, (req,res)=>{
 const {username,full_name,account_no,password,opening_balance=0}=req.body||{};
 if(!username||!full_name||!account_no||!password||String(password).length<8)
   return res.status(400).json({error:"أكمل البيانات، وكلمة المرور 8 أحرف على الأقل"});
 const bal=Number(opening_balance);
 if(!Number.isFinite(bal)||bal<0) return res.status(400).json({error:"الرصيد غير صالح"});
 try {
   const hash=bcrypt.hashSync(String(password),10);
   const info=db.prepare("INSERT INTO users(username,full_name,account_no,password_hash,balance) VALUES(?,?,?,?,?)")
     .run(String(username),String(full_name),String(account_no),hash,bal);
   res.json({ok:true,id:info.lastInsertRowid});
 } catch(e) { res.status(409).json({error:"اسم المستخدم أو رقم الحساب مستخدم بالفعل"}); }
});
app.post("/api/admin/balance", admin, (req,res)=>{
 const {user_id,amount,action,note=""}=req.body||{};
 const n=Number(amount);
 if(!Number.isInteger(Number(user_id))||!Number.isFinite(n)||n<=0||!["credit","debit"].includes(action))
   return res.status(400).json({error:"راجع بيانات العملية"});
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(Number(user_id));
 if(!u) return res.status(404).json({error:"الحساب غير موجود"});
 if(action==="debit" && u.balance<n) return res.status(400).json({error:"الرصيد التجريبي غير كافٍ"});
 const delta=action==="credit"?n:-n;
 const tx=db.transaction(()=>{
   db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(delta,u.id);
   db.prepare("INSERT INTO transactions(ref,to_user,amount,note) VALUES(?,?,?,?)")
     .run("SIM-"+Date.now()+"-"+Math.floor(Math.random()*1000),u.id,delta,String(note).slice(0,160));
 });
 tx(); res.json({ok:true,balance:db.prepare("SELECT balance FROM users WHERE id=?").get(u.id).balance});
});
app.post("/api/admin/status", admin, (req,res)=>{
 const {user_id,active}=req.body||{};
 db.prepare("UPDATE users SET active=? WHERE id=?").run(active?1:0,Number(user_id));
 res.json({ok:true});
});
app.get("/api/transactions", auth, (req,res)=>{
 let rows;
 if(req.session.user.role==="admin")
   rows=db.prepare(`SELECT t.*, a.full_name AS sender, b.full_name AS receiver
     FROM transactions t LEFT JOIN users a ON a.id=t.from_user LEFT JOIN users b ON b.id=t.to_user
     ORDER BY t.id DESC LIMIT 100`).all();
 else
   rows=db.prepare(`SELECT t.*, a.full_name AS sender, b.full_name AS receiver
     FROM transactions t LEFT JOIN users a ON a.id=t.from_user LEFT JOIN users b ON b.id=t.to_user
     WHERE t.from_user=? OR t.to_user=? ORDER BY t.id DESC LIMIT 50`)
     .all(req.session.user.id,req.session.user.id);
 res.json(rows);
});
app.post("/api/transfer", auth, (req,res)=>{
 if(req.session.user.role!=="user") return res.status(403).json({error:"استخدم حساب مستخدم تجريبي"});
 const {account_no,amount,note=""}=req.body||{};
 const n=Number(amount);
 if(!account_no||!Number.isFinite(n)||n<=0) return res.status(400).json({error:"أدخل رقم الحساب ومبلغاً صحيحاً"});
 const sender=db.prepare("SELECT * FROM users WHERE id=? AND active=1").get(req.session.user.id);
 const receiver=db.prepare("SELECT * FROM users WHERE account_no=? AND active=1").get(String(account_no));
 if(!receiver) return res.status(404).json({error:"الحساب التجريبي المستفيد غير موجود"});
 if(sender.id===receiver.id) return res.status(400).json({error:"لا يمكن التحويل إلى الحساب نفسه"});
 if(sender.balance<n) return res.status(400).json({error:"الرصيد التجريبي غير كافٍ"});
 const ref="SIM-"+Date.now()+"-"+Math.floor(Math.random()*10000);
 const run=db.transaction(()=>{
   db.prepare("UPDATE users SET balance=balance-? WHERE id=?").run(n,sender.id);
   db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(n,receiver.id);
   db.prepare("INSERT INTO transactions(ref,from_user,to_user,amount,note) VALUES(?,?,?,?,?)")
     .run(ref,sender.id,receiver.id,n,String(note).slice(0,160));
 });
 run();
 res.json({ok:true,ref,amount:n,sender:sender.full_name,receiver:receiver.full_name,
   balance:db.prepare("SELECT balance FROM users WHERE id=?").get(sender.id).balance,
   simulated:true});
});
app.listen(PORT,()=>console.log(`DigiBank Simulator running on :${PORT}`));