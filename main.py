import hashlib
import os
import secrets
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

SUPABASE_URL = os.environ.get("SUPABASE_URL", "https://llrtbwzvhbbmqeswasxx.supabase.co").rstrip("/")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "Sb_secret_v7ilkxu9S4E5rrqKXlPNLA_4tUMbS1S")

app = FastAPI(title="bona")

AVATAR_COLORS = ["#1f2937", "#1e3a8a", "#065f46", "#7c2d12", "#4c1d95", "#3f3f46"]


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return secrets.compare_digest(check, digest)


def sb_headers() -> dict:
    return {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {SUPABASE_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }


async def sb_get(table: str, params: dict) -> list:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.get(f"{SUPABASE_URL}/rest/v1/{table}", headers=sb_headers(), params=params)
        if r.status_code >= 400:
            raise HTTPException(status_code=500, detail=r.text)
        return r.json()


async def sb_post(table: str, payload: dict | list) -> list:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post(f"{SUPABASE_URL}/rest/v1/{table}", headers=sb_headers(), json=payload)
        if r.status_code >= 400:
            raise HTTPException(status_code=400, detail=r.text)
        return r.json()


class AuthRequest(BaseModel):
    login: str
    password: str
    username: Optional[str] = None
    avatar_bg: Optional[str] = None


class ProfileUpdate(BaseModel):
    user_id: str
    username: Optional[str] = None
    avatar_bg: Optional[str] = None


class PrivateChatRequest(BaseModel):
    user_id: str
    target_username: str


class GroupChatRequest(BaseModel):
    user_id: str
    title: str
    member_usernames: list[str] = []


class MessageRequest(BaseModel):
    chat_id: str
    sender_id: str
    text: str


@app.post("/api/register")
async def register(data: AuthRequest):
    login = data.login.strip().lower()
    username = (data.username or data.login).strip().lstrip("@").lower()
    if len(login) < 3 or len(data.password) < 4 or len(username) < 2:
        raise HTTPException(status_code=400, detail="Логин от 3 символов, пароль от 4, юзернейм от 2")

    existing_login = await sb_get("users", {"login": f"eq.{login}", "select": "id"})
    if existing_login:
        raise HTTPException(status_code=400, detail="Такой логин уже занят")

    existing_user = await sb_get("users", {"username": f"eq.{username}", "select": "id"})
    if existing_user:
        raise HTTPException(status_code=400, detail="Такой @username уже занят")

    avatar_bg = data.avatar_bg if data.avatar_bg in AVATAR_COLORS else secrets.choice(AVATAR_COLORS)
    created = await sb_post("users", {
        "login": login,
        "password_hash": hash_password(data.password),
        "username": username,
        "avatar_bg": avatar_bg,
    })
    u = created[0]
    return {"id": u["id"], "login": u["login"], "username": u["username"], "avatar_bg": u["avatar_bg"]}


@app.post("/api/login")
async def login(data: AuthRequest):
    login_val = data.login.strip().lower()
    rows = await sb_get("users", {"login": f"eq.{login_val}", "select": "*"})
    if not rows or not verify_password(data.password, rows[0]["password_hash"]):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    u = rows[0]
    return {"id": u["id"], "login": u["login"], "username": u["username"], "avatar_bg": u["avatar_bg"]}


@app.post("/api/profile")
async def update_profile(data: ProfileUpdate):
    patch = {}
    if data.username:
        clean = data.username.strip().lstrip("@").lower()
        if len(clean) < 2:
            raise HTTPException(status_code=400, detail="Юзернейм слишком короткий")
        taken = await sb_get("users", {"username": f"eq.{clean}", "id": f"neq.{data.user_id}", "select": "id"})
        if taken:
            raise HTTPException(status_code=400, detail="Этот @username уже занят")
        patch["username"] = clean
    if data.avatar_bg and data.avatar_bg in AVATAR_COLORS:
        patch["avatar_bg"] = data.avatar_bg
    if not patch:
        raise HTTPException(status_code=400, detail="Нет изменений")

    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.patch(
            f"{SUPABASE_URL}/rest/v1/users",
            headers=sb_headers(),
            params={"id": f"eq.{data.user_id}"},
            json=patch,
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=400, detail=r.text)
        u = r.json()[0]
    return {"id": u["id"], "login": u["login"], "username": u["username"], "avatar_bg": u["avatar_bg"]}


@app.get("/api/chats/{user_id}")
async def get_chats(user_id: str):
    memberships = await sb_get("chat_members", {"user_id": f"eq.{user_id}", "select": "chat_id"})
    chat_ids = [m["chat_id"] for m in memberships]
    if not chat_ids:
        return {"chats": []}

    in_filter = f"in.({','.join(chat_ids)})"
    chats = await sb_get("chats", {"id": in_filter, "select": "*", "order": "created_at.desc"})
    all_members = await sb_get("chat_members", {"chat_id": in_filter, "select": "chat_id,user_id"})
    user_ids = list({m["user_id"] for m in all_members})
    users = await sb_get("users", {"id": f"in.({','.join(user_ids)})", "select": "id,username,avatar_bg"})
    user_map = {u["id"]: u for u in users}

    members_by_chat: dict[str, list] = {cid: [] for cid in chat_ids}
    for m in all_members:
        if m["chat_id"] in members_by_chat and m["user_id"] in user_map:
            members_by_chat[m["chat_id"]].append(user_map[m["user_id"]])

    result = []
    for c in chats:
        cid = c["id"]
        c_members = members_by_chat.get(cid, [])
        if c["type"] == "private":
            other = next((u for u in c_members if u["id"] != user_id), None)
            title = f"@{other['username']}" if other else "Личный чат"
            avatar_bg = other["avatar_bg"] if other else "#27272a"
        else:
            title = c["title"] or "Группа"
            avatar_bg = "#1e3a8a"

        msgs = await sb_get("messages", {
            "chat_id": f"eq.{cid}",
            "select": "text,sent_at",
            "order": "sent_at.desc",
            "limit": "1",
        })
        last_msg = msgs[0]["text"] if msgs else "Нет сообщений"
        result.append({
            "id": cid,
            "type": c["type"],
            "title": title,
            "avatar_bg": avatar_bg,
            "members_count": len(c_members),
            "last_message": last_msg,
        })
    return {"chats": result}


@app.post("/api/chats/private")
async def create_private_chat(data: PrivateChatRequest):
    target_name = data.target_username.strip().lstrip("@").lower()
    targets = await sb_get("users", {"username": f"eq.{target_name}", "select": "id,username,avatar_bg"})
    if not targets:
        raise HTTPException(status_code=404, detail="Пользователь с таким @username не найден")
    target = targets[0]
    if target["id"] == data.user_id:
        raise HTTPException(status_code=400, detail="Нельзя создать чат с самим собой")

    my_chats = await sb_get("chat_members", {"user_id": f"eq.{data.user_id}", "select": "chat_id"})
    my_ids = {m["chat_id"] for m in my_chats}
    if my_ids:
        their_chats = await sb_get("chat_members", {
            "user_id": f"eq.{target['id']}",
            "chat_id": f"in.({','.join(my_ids)})",
            "select": "chat_id",
        })
        common_ids = [m["chat_id"] for m in their_chats]
        if common_ids:
            privs = await sb_get("chats", {"id": f"in.({','.join(common_ids)})", "type": "eq.private", "select": "id"})
            if privs:
                return {"chat_id": privs[0]["id"]}

    chat_rows = await sb_post("chats", {"type": "private", "created_by": data.user_id})
    cid = chat_rows[0]["id"]
    await sb_post("chat_members", [
        {"chat_id": cid, "user_id": data.user_id, "role": "member"},
        {"chat_id": cid, "user_id": target["id"], "role": "member"},
    ])
    return {"chat_id": cid}


@app.post("/api/chats/group")
async def create_group_chat(data: GroupChatRequest):
    title = data.title.strip()
    if len(title) < 2:
        raise HTTPException(status_code=400, detail="Укажи название группы")

    chat_rows = await sb_post("chats", {"type": "group", "title": title, "created_by": data.user_id})
    cid = chat_rows[0]["id"]

    member_ids = {data.user_id}
    for raw_name in data.member_usernames:
        clean = raw_name.strip().lstrip("@").lower()
        if not clean:
            continue
        found = await sb_get("users", {"username": f"eq.{clean}", "select": "id"})
        if found:
            member_ids.add(found[0]["id"])

    rows = [
        {"chat_id": cid, "user_id": uid, "role": "admin" if uid == data.user_id else "member"}
        for uid in member_ids
    ]
    await sb_post("chat_members", rows)
    return {"chat_id": cid}


@app.get("/api/messages/{chat_id}")
async def get_messages(chat_id: str):
    msgs = await sb_get("messages", {
        "chat_id": f"eq.{chat_id}",
        "select": "id,sender_id,text,sent_at",
        "order": "sent_at.asc",
        "limit": "100",
    })
    sender_ids = list({m["sender_id"] for m in msgs if m.get("sender_id")})
    users_map = {}
    if sender_ids:
        users = await sb_get("users", {"id": f"in.({','.join(sender_ids)})", "select": "id,username,avatar_bg"})
        users_map = {u["id"]: u for u in users}

    enriched = []
    for m in msgs:
        u = users_map.get(m.get("sender_id"), {})
        enriched.append({
            "id": m["id"],
            "sender_id": m.get("sender_id"),
            "username": u.get("username", "user"),
            "avatar_bg": u.get("avatar_bg", "#27272a"),
            "text": m["text"],
            "sent_at": m["sent_at"],
        })
    return {"messages": enriched}


@app.post("/api/messages")
async def send_message(data: MessageRequest):
    txt = data.text.strip()
    if not txt:
        raise HTTPException(status_code=400, detail="Сообщение пустое")
    rows = await sb_post("messages", {
        "chat_id": data.chat_id,
        "sender_id": data.sender_id,
        "text": txt,
    })
    return {"message": rows[0]}


HTML_APP = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover" />
<title>bona</title>
<style>
  :root {
    --bg: #0b0b0d;
    --surface: #141418;
    --surface-2: #1c1c22;
    --border: #26262e;
    --text: #f4f4f6;
    --muted: #8e8e98;
    --accent: #ffffff;
    --accent-text: #0b0b0d;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body {
    margin: 0; padding: 0;
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    height: 100dvh; overflow: hidden;
  }
  .app {
    max-width: 480px; margin: 0 auto; height: 100dvh;
    display: flex; flex-direction: column; position: relative;
  }
  .screen { display: none; flex-direction: column; height: 100%; width: 100%; }
  .screen.active { display: flex; }

  .auth-wrap {
    padding: 36px 22px 24px; display: flex; flex-direction: column;
    justify-content: center; height: 100%; gap: 14px;
  }
  .brand { font-size: 32px; font-weight: 700; letter-spacing: -0.03em; margin-bottom: 4px; }
  .sub { color: var(--muted); font-size: 14px; margin-bottom: 10px; }
  .tabs { display: grid; grid-template-columns: 1fr 1fr; background: var(--surface); border-radius: 12px; padding: 4px; border: 1px solid var(--border); }
  .tab {
    padding: 10px; border: 0; background: transparent; color: var(--muted);
    border-radius: 9px; font-size: 14px; font-weight: 600; cursor: pointer;
  }
  .tab.active { background: var(--surface-2); color: var(--text); }

  input, button { font-family: inherit; font-size: 16px; }
  .inp {
    width: 100%; padding: 14px; border-radius: 12px;
    background: var(--surface); border: 1px solid var(--border);
    color: var(--text); outline: none;
  }
  .inp:focus { border-color: #52525b; }
  .btn {
    width: 100%; padding: 14px; border-radius: 12px; border: 0;
    background: var(--accent); color: var(--accent-text);
    font-weight: 600; cursor: pointer;
  }
  .btn-ghost {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  }
  .err { color: #f87171; font-size: 13px; min-height: 18px; }

  .topbar {
    display: flex; align-items: center; justify-content: space-between;
    padding: 14px 16px; border-bottom: 1px solid var(--border); background: var(--bg);
    gap: 10px;
  }
  .topbar-title { font-size: 18px; font-weight: 700; flex: 1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .icon-btn {
    background: var(--surface); border: 1px solid var(--border); color: var(--text);
    border-radius: 10px; padding: 8px 12px; font-size: 14px; font-weight: 600; cursor: pointer;
  }
  .chat-list { flex: 1; overflow-y: auto; padding: 8px 12px; }
  .chat-item {
    display: flex; align-items: center; gap: 12px; padding: 12px;
    border-radius: 14px; cursor: pointer; margin-bottom: 4px;
  }
  .chat-item:active { background: var(--surface); }
  .avatar {
    width: 44px; height: 44px; border-radius: 50%; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    font-weight: 700; font-size: 16px; color: #fff; border: 1px solid rgba(255,255,255,0.08);
  }
  .chat-meta { flex: 1; min-width: 0; }
  .chat-name { font-weight: 600; font-size: 15px; }
  .chat-last { color: var(--muted); font-size: 13px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 2px; }

  .msgs {
    flex: 1; overflow-y: auto; padding: 14px 14px 18px;
    display: flex; flex-direction: column; gap: 8px;
  }
  .msg {
    max-width: 78%; padding: 10px 13px; border-radius: 16px;
    font-size: 15px; line-height: 1.35; word-wrap: break-word;
  }
  .msg.other { align-self: flex-start; background: var(--surface-2); border-bottom-left-radius: 4px; }
  .msg.mine { align-self: flex-end; background: var(--accent); color: var(--accent-text); border-bottom-right-radius: 4px; }
  .msg-sender { font-size: 11px; color: var(--muted); margin-bottom: 3px; font-weight: 600; }
  .composer {
    display: flex; gap: 8px; padding: 10px 12px calc(10px + env(safe-area-inset-bottom));
    border-top: 1px solid var(--border); background: var(--bg);
  }
  .composer .inp { padding: 11px 14px; border-radius: 20px; }
  .send-btn {
    padding: 0 16px; border-radius: 20px; border: 0;
    background: var(--accent); color: var(--accent-text); font-weight: 700; cursor: pointer;
  }

  .sheet {
    display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.7);
    z-index: 20; align-items: flex-end; justify-content: center;
  }
  .sheet.open { display: flex; }
  .sheet-box {
    width: 100%; max-width: 480px; background: var(--surface);
    border-top-left-radius: 20px; border-top-right-radius: 20px;
    padding: 20px 18px calc(24px + env(safe-area-inset-bottom));
    display: flex; flex-direction: column; gap: 12px; border-top: 1px solid var(--border);
  }
  .colors { display: flex; gap: 10px; }
  .swatch {
    width: 34px; height: 34px; border-radius: 50%; border: 2px solid transparent; cursor: pointer;
  }
  .swatch.active { border-color: #fff; transform: scale(1.08); }
</style>
</head>
<body>
<div class="app">
  <section id="screen-auth" class="screen active">
    <div class="auth-wrap">
      <div class="brand">bona</div>
      <div class="sub">Минималистичный мессенджер</div>
      <div class="tabs">
        <button class="tab active" id="tab-login" onclick="switchAuth('login')">Вход</button>
        <button class="tab" id="tab-reg" onclick="switchAuth('reg')">Регистрация</button>
      </div>
      <input class="inp" id="auth-login" placeholder="Логин" autocomplete="username" />
      <input class="inp" id="auth-username" placeholder="Юзернейм (например, bona_user)" style="display:none;" />
      <input class="inp" id="auth-password" type="password" placeholder="Пароль" autocomplete="current-password" />
      <div class="err" id="auth-err"></div>
      <button class="btn" id="auth-submit" onclick="submitAuth()">Войти</button>
    </div>
  </section>

  <section id="screen-chats" class="screen">
    <div class="topbar">
      <div class="avatar" id="my-avatar" onclick="openProfile()" style="width:36px;height:36px;font-size:14px;">B</div>
      <div class="topbar-title" id="my-handle">bona</div>
      <button class="icon-btn" onclick="openNewChat()">+ Чат</button>
      <button class="icon-btn" onclick="openNewGroup()">+ Группа</button>
    </div>
    <div class="chat-list" id="chat-list"></div>
  </section>

  <section id="screen-room" class="screen">
    <div class="topbar">
      <button class="icon-btn" onclick="backToChats()">←</button>
      <div class="topbar-title" id="room-title">Чат</div>
    </div>
    <div class="msgs" id="msgs"></div>
    <form class="composer" onsubmit="sendMsg(event)">
      <input class="inp" id="msg-input" placeholder="Сообщение..." autocomplete="off" />
      <button class="send-btn" type="submit">↑</button>
    </form>
  </section>
</div>

<div class="sheet" id="sheet-chat" onclick="if(event.target===this)closeSheets()">
  <div class="sheet-box">
    <div style="font-weight:700;font-size:17px;">Новый личный чат</div>
    <input class="inp" id="target-username" placeholder="@username собеседника" />
    <div class="err" id="chat-err"></div>
    <button class="btn" onclick="createPrivate()">Открыть чат</button>
  </div>
</div>

<div class="sheet" id="sheet-group" onclick="if(event.target===this)closeSheets()">
  <div class="sheet-box">
    <div style="font-weight:700;font-size:17px;">Новая группа</div>
    <input class="inp" id="group-title" placeholder="Название группы" />
    <input class="inp" id="group-members" placeholder="Юзернеймы через запятую (user1, user2)" />
    <div class="err" id="group-err"></div>
    <button class="btn" onclick="createGroup()">Создать группу</button>
  </div>
</div>

<div class="sheet" id="sheet-profile" onclick="if(event.target===this)closeSheets()">
  <div class="sheet-box">
    <div style="font-weight:700;font-size:17px;">Профиль</div>
    <input class="inp" id="edit-username" placeholder="Новый @username" />
    <div style="font-size:13px;color:var(--muted);">Цвет аватарки</div>
    <div class="colors" id="swatch-list"></div>
    <div class="err" id="profile-err"></div>
    <button class="btn" onclick="saveProfile()">Сохранить</button>
    <button class="btn btn-ghost" onclick="logout()">Выйти из аккаунта</button>
  </div>
</div>

<script>
const COLORS = ["#1f2937", "#1e3a8a", "#065f46", "#7c2d12", "#4c1d95", "#3f3f46"];
let authMode = "login";
let me = JSON.parse(localStorage.getItem("bona_user") || "null");
let currentChat = null;
let selectedColor = COLORS[0];
let pollTimer = null;

function showScreen(id) {
  document.querySelectorAll(".screen").forEach(s => s.classList.remove("active"));
  document.getElementById(id).classList.add("active");
}

function switchAuth(mode) {
  authMode = mode;
  document.getElementById("tab-login").classList.toggle("active", mode === "login");
  document.getElementById("tab-reg").classList.toggle("active", mode === "reg");
  document.getElementById("auth-username").style.display = mode === "reg" ? "block" : "none";
  document.getElementById("auth-submit").textContent = mode === "login" ? "Войти" : "Создать аккаунт";
  document.getElementById("auth-err").textContent = "";
}

async function submitAuth() {
  const login = document.getElementById("auth-login").value.trim();
  const password = document.getElementById("auth-password").value;
  const username = document.getElementById("auth-username").value.trim();
  const errEl = document.getElementById("auth-err");
  errEl.textContent = "";

  const url = authMode === "login" ? "/api/login" : "/api/register";
  const body = authMode === "login" ? { login, password } : { login, password, username: username || login };

  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) {
    errEl.textContent = data.detail || "Ошибка";
    return;
  }
  me = data;
  localStorage.setItem("bona_user", JSON.stringify(me));
  enterChats();
}

function renderMeBar() {
  const av = document.getElementById("my-avatar");
  av.style.background = me.avatar_bg || "#1f2937";
  av.textContent = (me.username || "B")[0].toUpperCase();
  document.getElementById("my-handle").textContent = "@" + me.username;
}

async function enterChats() {
  renderMeBar();
  showScreen("screen-chats");
  await loadChats();
  clearInterval(pollTimer);
  pollTimer = setInterval(loadChats, 3000);
}

async function loadChats() {
  if (!me) return;
  const r = await fetch(`/api/chats/${me.id}`);
  if (!r.ok) return;
  const data = await r.json();
  const list = document.getElementById("chat-list");
  if (!data.chats.length) {
    list.innerHTML = `<div style="color:var(--muted);text-align:center;margin-top:40px;font-size:14px;">Пока нет чатов. Нажми «+ Чат» или «+ Группа».</div>`;
    return;
  }
  list.innerHTML = data.chats.map(c => `
    <div class="chat-item" onclick="openRoom('${c.id}', '${escapeHtml(c.title)}')">
      <div class="avatar" style="background:${c.avatar_bg}">${escapeHtml((c.title.replace('@','')[0] || 'B').toUpperCase())}</div>
      <div class="chat-meta">
        <div class="chat-name">${escapeHtml(c.title)}</div>
        <div class="chat-last">${escapeHtml(c.last_message)}</div>
      </div>
    </div>
  `).join("");
}

function openRoom(chatId, title) {
  currentChat = { id: chatId, title };
  document.getElementById("room-title").textContent = title;
  showScreen("screen-room");
  loadMessages(true);
  clearInterval(pollTimer);
  pollTimer = setInterval(() => loadMessages(false), 1500);
}

function backToChats() {
  currentChat = null;
  enterChats();
}

async function loadMessages(scrollBottom) {
  if (!currentChat) return;
  const r = await fetch(`/api/messages/${currentChat.id}`);
  if (!r.ok) return;
  const data = await r.json();
  const box = document.getElementById("msgs");
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;

  box.innerHTML = data.messages.map(m => {
    const mine = m.sender_id === me.id;
    return `
      <div class="msg ${mine ? 'mine' : 'other'}">
        ${!mine ? `<div class="msg-sender">@${escapeHtml(m.username)}</div>` : ''}
        <div>${escapeHtml(m.text)}</div>
      </div>
    `;
  }).join("");

  if (scrollBottom || nearBottom) {
    box.scrollTop = box.scrollHeight;
  }
}

async function sendMsg(e) {
  e.preventDefault();
  const inp = document.getElementById("msg-input");
  const text = inp.value.trim();
  if (!text || !currentChat) return;
  inp.value = "";
  await fetch("/api/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: currentChat.id, sender_id: me.id, text }),
  });
  await loadMessages(true);
}

function openNewChat() {
  document.getElementById("chat-err").textContent = "";
  document.getElementById("target-username").value = "";
  document.getElementById("sheet-chat").classList.add("open");
}

function openNewGroup() {
  document.getElementById("group-err").textContent = "";
  document.getElementById("group-title").value = "";
  document.getElementById("group-members").value = "";
  document.getElementById("sheet-group").classList.add("open");
}

function openProfile() {
  document.getElementById("profile-err").textContent = "";
  document.getElementById("edit-username").value = me.username;
  selectedColor = me.avatar_bg || COLORS[0];
  const sw = document.getElementById("swatch-list");
  sw.innerHTML = COLORS.map(col => `
    <div class="swatch ${col === selectedColor ? 'active' : ''}" style="background:${col}" onclick="pickColor('${col}', this)"></div>
  `).join("");
  document.getElementById("sheet-profile").classList.add("open");
}

function pickColor(col, el) {
  selectedColor = col;
  document.querySelectorAll(".swatch").forEach(s => s.classList.remove("active"));
  el.classList.add("active");
}

function closeSheets() {
  document.querySelectorAll(".sheet").forEach(s => s.classList.remove("open"));
}

async function createPrivate() {
  const target = document.getElementById("target-username").value.trim();
  const errEl = document.getElementById("chat-err");
  const r = await fetch("/api/chats/private", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: me.id, target_username: target }),
  });
  const data = await r.json();
  if (!r.ok) { errEl.textContent = data.detail || "Ошибка"; return; }
  closeSheets();
  await loadChats();
  openRoom(data.chat_id, "@" + target.replace(/^@/, "").toLowerCase());
}

async function createGroup() {
  const title = document.getElementById("group-title").value.trim();
  const rawMembers = document.getElementById("group-members").value;
  const member_usernames = rawMembers.split(",").map(s => s.trim()).filter(Boolean);
  const errEl = document.getElementById("group-err");
  const r = await fetch("/api/chats/group", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: me.id, title, member_usernames }),
  });
  const data = await r.json();
  if (!r.ok) { errEl.textContent = data.detail || "Ошибка"; return; }
  closeSheets();
  await loadChats();
  openRoom(data.chat_id, title);
}

async function saveProfile() {
  const username = document.getElementById("edit-username").value.trim();
  const errEl = document.getElementById("profile-err");
  const r = await fetch("/api/profile", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: me.id, username, avatar_bg: selectedColor }),
  });
  const data = await r.json();
  if (!r.ok) { errEl.textContent = data.detail || "Ошибка"; return; }
  me = data;
  localStorage.setItem("bona_user", JSON.stringify(me));
  renderMeBar();
  closeSheets();
  await loadChats();
}

function logout() {
  localStorage.removeItem("bona_user");
  me = null;
  clearInterval(pollTimer);
  closeSheets();
  showScreen("screen-auth");
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

if (me) {
  enterChats();
}
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTML_APP
