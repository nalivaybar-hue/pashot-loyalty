import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import parse_qsl

import asyncpg
from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import CommandStart
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
    WebAppInfo,
)
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("pashot")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
WEBAPP_URL = os.getenv("WEBAPP_URL", "").strip()
OWNER_ID = int(os.getenv("OWNER_ID", "495931003"))
QR_SECRET = os.getenv("QR_SECRET", secrets.token_hex(32))

CAFE_LOCATION = "г. Анапа, ул. Горького, 6"
CAFE_NAME = "ПАШОТ — ВКУСНО ЗДЕСЬ"

pool: Optional[asyncpg.Pool] = None
bot: Optional[Bot] = None
dp = Dispatcher()
router = Router()


# --- Проверка подписи Telegram WebApp initData ---
def verify_telegram_init_data(init_data: str) -> dict:
    if not init_data or not BOT_TOKEN:
        raise HTTPException(status_code=401, detail="Отсутствуют данные авторизации Telegram")
    parsed = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = parsed.pop("hash", None)
    if not received_hash:
        raise HTTPException(status_code=401, detail="Некорректная подпись Telegram")

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calculated_hash = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        raise HTTPException(status_code=401, detail="Ошибка проверки подписи Telegram")

    auth_date = int(parsed.get("auth_date", "0"))
    if time.time() - auth_date > 86400:
        raise HTTPException(status_code=401, detail="Сессия устарела, откройте карту заново")

    user_raw = parsed.get("user")
    if not user_raw:
        raise HTTPException(status_code=401, detail="Данные пользователя не переданы")
    return json.loads(user_raw)


# --- Генерация и проверка динамического QR-кода (срок жизни 45 сек) ---
def make_qr_token(tg_id: int) -> str:
    ts = int(time.time())
    nonce = secrets.token_hex(4)
    payload = f"{tg_id}:{ts}:{nonce}"
    sig = hmac.new(QR_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
    return f"PSH:{payload}:{sig}"


def verify_qr_token(token: str) -> int:
    try:
        prefix, tg_str, ts_str, nonce, sig = token.strip().split(":")
        if prefix != "PSH":
            raise ValueError("Bad prefix")
        payload = f"{tg_str}:{ts_str}:{nonce}"
        expected = hmac.new(QR_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
        if not hmac.compare_digest(sig, expected):
            raise ValueError("Bad signature")
        if abs(time.time() - int(ts_str)) > 60:
            raise ValueError("QR-код устарел (скриншоты не принимаются). Попросите гостя обновить экран.")
        return int(tg_str)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e) if "QR-код" in str(e) else "Недействительный QR-код")


# --- Инициализация таблиц PostgreSQL ---
async def init_db():
    async with pool.acquire() as conn:
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                tg_id BIGINT PRIMARY KEY,
                username TEXT,
                first_name TEXT,
                last_name TEXT,
                card_code TEXT UNIQUE,
                stamps INT NOT NULL DEFAULT 0,
                total_stamps INT NOT NULL DEFAULT 0,
                total_gifts INT NOT NULL DEFAULT 0,
                consent_marketing BOOLEAN DEFAULT NULL,
                consent_updated_at TIMESTAMPTZ,
                last_visit_at TIMESTAMPTZ,
                last_miss_sent_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS staff (
                tg_id BIGINT PRIMARY KEY,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('owner', 'barista', 'waiter')),
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS transactions (
                id SERIAL PRIMARY KEY,
                guest_tg_id BIGINT NOT NULL REFERENCES users(tg_id),
                staff_tg_id BIGINT NOT NULL,
                staff_name TEXT NOT NULL,
                staff_role TEXT NOT NULL,
                action_type TEXT NOT NULL, -- 'stamp', 'gift', 'adjust'
                delta INT NOT NULL,
                receipt_ref TEXT,
                reason TEXT,
                location TEXT NOT NULL DEFAULT 'г. Анапа, ул. Горького, 6',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_receipt
            ON transactions (receipt_ref)
            WHERE receipt_ref IS NOT NULL AND receipt_ref <> '';

            CREATE TABLE IF NOT EXISTS settings (
                id INT PRIMARY KEY DEFAULT 1,
                stamps_required INT NOT NULL DEFAULT 5,
                gift_title TEXT NOT NULL DEFAULT '6-й кофейный напиток с собой в подарок',
                rules_text TEXT NOT NULL DEFAULT '1 кофе с собой = 1 штамп. Накопите 5 штампов и получите 6-й кофейный напиток в подарок! После получения подарка цикл штампов начинается заново. Точка действия: г. Анапа, ул. Горького, 6.',
                miss_days INT NOT NULL DEFAULT 10,
                miss_text TEXT NOT NULL DEFAULT 'Давно вас не видели в ПАШОТ! 🧡\n\nУ нас всегда есть повод встретиться: любимые завтраки, вкусный кофе и приятная атмосфера.\n\nЗаглядывайте в гости — для вас приготовлен небольшой бонус!',
                cooldown_seconds INT NOT NULL DEFAULT 120
            );

            CREATE TABLE IF NOT EXISTS promos (
                id SERIAL PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS used_nonces (
                nonce TEXT PRIMARY KEY,
                used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """)
        await conn.execute("""
            INSERT INTO settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
        """)
        await conn.execute("""
            INSERT INTO staff (tg_id, full_name, role, active)
            VALUES ($1, 'Владелец ПАШОТ', 'owner', TRUE)
            ON CONFLICT (tg_id) DO UPDATE SET role = 'owner', active = TRUE;
        """, OWNER_ID)


async def ensure_user(conn, tg_user: dict) -> asyncpg.Record:
    tg_id = int(tg_user["id"])
    first_name = tg_user.get("first_name", "Гость")
    last_name = tg_user.get("last_name", "")
    username = tg_user.get("username", "")
    card_code = f"PSH-{str(tg_id)[-6:]}"
    await conn.execute("""
        INSERT INTO users (tg_id, username, first_name, last_name, card_code)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tg_id) DO UPDATE SET
            username = EXCLUDED.username,
            first_name = EXCLUDED.first_name,
            last_name = EXCLUDED.last_name;
    """, tg_id, username, first_name, last_name, card_code)
    return await conn.fetchrow("SELECT * FROM users WHERE tg_id = $1", tg_id)


async def get_role(conn, tg_id: int) -> str:
    if tg_id == OWNER_ID:
        return "owner"
    row = await conn.fetchrow("SELECT role, active FROM staff WHERE tg_id = $1", tg_id)
    if row and row["active"]:
        return row["role"]
    return "guest"


# --- Telegram-бот: старт, согласие, отписка ---
@router.message(CommandStart())
async def cmd_start(message: Message):
    async with pool.acquire() as conn:
        user = await ensure_user(conn, {
            "id": message.from_user.id,
            "first_name": message.from_user.first_name,
            "last_name": message.from_user.last_name or "",
            "username": message.from_user.username or "",
        })

    if user["consent_marketing"] is None:
        kb = InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="✅ Согласен получать бонусы и новости", callback_data="consent_yes")],
            [InlineKeyboardButton(text="Без рассылок, только карта", callback_data="consent_no")],
        ])
        await message.answer(
            f"Добро пожаловать в <b>{CAFE_NAME}</b>! ☕\n"
            f"📍 {CAFE_LOCATION}\n\n"
            "Здесь живёт ваша цифровая карта гостя:\n"
            "• <b>1 кофе с собой = 1 штамп</b>\n"
            "• <b>5 штампов = 6-й кофе в подарок</b>\n\n"
            "Разрешите отправлять вам персональные бонусы и напоминания от кафе?",
            reply_markup=kb,
            parse_mode="HTML",
        )
    else:
        await send_card_button(message)


async def send_card_button(target):
    url = WEBAPP_URL or "https://example.com"
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="☕ Открыть карту гостя", web_app=WebAppInfo(url=url))]
    ])
    text = f"<b>{CAFE_NAME}</b>\nВаша персональная карта гостя готова:"
    if isinstance(target, CallbackQuery):
        await target.message.answer(text, reply_markup=kb, parse_mode="HTML")
    else:
        await target.answer(text, reply_markup=kb, parse_mode="HTML")


@router.callback_query(F.data.in_({"consent_yes", "consent_no"}))
async def cb_consent(call: CallbackQuery):
    agreed = call.data == "consent_yes"
    async with pool.acquire() as conn:
        await conn.execute("""
            UPDATE users SET consent_marketing = $1, consent_updated_at = NOW()
            WHERE tg_id = $2
        """, agreed, call.from_user.id)
    await call.answer("Выбор сохранён!")
    await send_card_button(call)


@router.callback_query(F.data == "unsubscribe_miss")
async def cb_unsubscribe(call: CallbackQuery):
    async with pool.acquire() as conn:
        await conn.execute("""
            UPDATE users SET consent_marketing = FALSE, consent_updated_at = NOW()
            WHERE tg_id = $1
        """, call.from_user.id)
    await call.answer("Вы отписались от рассылок", show_alert=True)
    await call.message.edit_reply_markup(reply_markup=None)


# --- Фоновая рассылка «Скучаем» ---
async def miss_you_worker():
    while True:
        try:
            await asyncio.sleep(3600)  # проверка каждый час
            if not pool or not bot:
                continue
            async with pool.acquire() as conn:
                cfg = await conn.fetchrow("SELECT * FROM settings WHERE id = 1")
                guests = await conn.fetch("""
                    SELECT tg_id FROM users
                    WHERE consent_marketing = TRUE
                      AND last_visit_at IS NOT NULL
                      AND last_visit_at < NOW() - ($1 || ' days')::INTERVAL
                      AND (last_miss_sent_at IS NULL OR last_miss_sent_at < NOW() - ($1 || ' days')::INTERVAL)
                    LIMIT 30
                """, str(cfg["miss_days"]))

                kb = InlineKeyboardMarkup(inline_keyboard=[
                    [InlineKeyboardButton(text="☕ Открыть карту гостя", web_app=WebAppInfo(url=WEBAPP_URL or "https://example.com"))],
                    [InlineKeyboardButton(text="Отписаться от напоминаний", callback_data="unsubscribe_miss")],
                ])

                for g in guests:
                    try:
                        await bot.send_message(g["tg_id"], cfg["miss_text"], reply_markup=kb)
                        await conn.execute("UPDATE users SET last_miss_sent_at = NOW() WHERE tg_id = $1", g["tg_id"])
                        await asyncio.sleep(0.3)
                    except Exception as send_err:
                        logger.warning(f"Не удалось отправить {g['tg_id']}: {send_err}")
        except Exception as e:
            logger.error(f"Ошибка фоновой рассылки: {e}")


# --- Жизненный цикл FastAPI + запуск бота ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    global pool, bot
    pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=10)
    await init_db()
       dp.include_router(router)

    print("TOKEN EXISTS:", bool(BOT_TOKEN))
    print("TOKEN LENGTH:", len(BOT_TOKEN))
    print("TOKEN COLONS:", BOT_TOKEN.count(":"))

    bot = Bot(token=BOT_TOKEN)
    polling_task = asyncio.create_task(dp.start_polling(bot))
    worker_task = asyncio.create_task(miss_you_worker())    yield
    polling_task.cancel()
    worker_task.cancel()
    await bot.session.close()
    await pool.close()


app = FastAPI(lifespan=lifespan)


@app.get("/")
async def index():
    return FileResponse("index.html")


# --- API для Mini App ---
@app.get("/api/me")
async def api_me(x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    async with pool.acquire() as conn:
        user = await ensure_user(conn, tg_user)
        role = await get_role(conn, user["tg_id"])
        cfg = await conn.fetchrow("SELECT * FROM settings WHERE id = 1")
        history = await conn.fetch("""
            SELECT action_type, delta, staff_name, reason, created_at
            FROM transactions WHERE guest_tg_id = $1
            ORDER BY created_at DESC LIMIT 20
        """, user["tg_id"])
        promos = await conn.fetch("SELECT id, title, description FROM promos WHERE active = TRUE ORDER BY id DESC")

    return {
        "user": {
            "tg_id": user["tg_id"],
            "name": f"{user['first_name']} {user['last_name']}".strip(),
            "card_code": user["card_code"],
            "stamps": user["stamps"],
            "total_stamps": user["total_stamps"],
            "total_gifts": user["total_gifts"],
            "consent_marketing": user["consent_marketing"],
        },
        "role": role,
        "qr_token": make_qr_token(user["tg_id"]),
        "settings": dict(cfg),
        "history": [dict(h) for h in history],
        "promos": [dict(p) for p in promos],
        "cafe": {"name": CAFE_NAME, "location": CAFE_LOCATION},
    }


class ConsentReq(BaseModel):
    consent: bool


@app.post("/api/consent")
async def api_consent(body: ConsentReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    async with pool.acquire() as conn:
        await conn.execute("""
            UPDATE users SET consent_marketing = $1, consent_updated_at = NOW()
            WHERE tg_id = $2
        """, body.consent, int(tg_user["id"]))
    return {"ok": True}


@app.get("/api/qr")
async def api_qr(x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    return {"qr_token": make_qr_token(int(tg_user["id"]))}


class LookupReq(BaseModel):
    query: str


@app.post("/api/staff/lookup")
async def staff_lookup(body: LookupReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    staff_id = int(tg_user["id"])
    async with pool.acquire() as conn:
        role = await get_role(conn, staff_id)
        if role not in ("owner", "barista", "waiter"):
            raise HTTPException(status_code=403, detail="Нет прав сотрудника")

        q = body.query.strip()
        if q.startswith("PSH:"):
            guest_id = verify_qr_token(q)
            guest = await conn.fetchrow("SELECT * FROM users WHERE tg_id = $1", guest_id)
        else:
            if role == "barista":
                raise HTTPException(status_code=403, detail="Бариста сканирует только QR-код гостя")
            guest = await conn.fetchrow("""
                SELECT * FROM users
                WHERE UPPER(card_code) = UPPER($1) OR first_name ILIKE $2
                ORDER BY last_visit_at DESC NULLS LAST LIMIT 1
            """, q, f"%{q}%")

        if not guest:
            raise HTTPException(status_code=404, detail="Карта гостя не найдена")

        cfg = await conn.fetchrow("SELECT * FROM settings WHERE id = 1")
        gift_available = guest["stamps"] >= cfg["stamps_required"]
        return {
            "guest": {
                "tg_id": guest["tg_id"],
                "name": f"{guest['first_name']} {guest['last_name']}".strip(),
                "card_code": guest["card_code"],
                "stamps": guest["stamps"],
                "total_gifts": guest["total_gifts"],
                "gift_available": gift_available,
                "gift_title": cfg["gift_title"],
                "stamps_required": cfg["stamps_required"],
            }
        }


class StampActionReq(BaseModel):
    guest_tg_id: int
    action: str  # 'add_stamp' или 'redeem_gift'
    receipt_ref: str = ""
    qr_nonce: str = ""


@app.post("/api/staff/action")
async def staff_action(body: StampActionReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    staff_id = int(tg_user["id"])
    async with pool.acquire() as conn:
        role = await get_role(conn, staff_id)
        if role not in ("owner", "barista", "waiter"):
            raise HTTPException(status_code=403, detail="Нет прав сотрудника")

        staff_row = await conn.fetchrow("SELECT full_name FROM staff WHERE tg_id = $1", staff_id)
        staff_name = staff_row["full_name"] if staff_row else tg_user.get("first_name", "Сотрудник")

        async with conn.transaction():
            if body.qr_nonce:
                exists = await conn.fetchval("SELECT 1 FROM used_nonces WHERE nonce = $1", body.qr_nonce)
                if exists:
                    raise HTTPException(status_code=400, detail="Этот QR-код уже использован (защита от дублей)")
                await conn.execute("INSERT INTO used_nonces (nonce) VALUES ($1)", body.qr_nonce)

            guest = await conn.fetchrow("SELECT * FROM users WHERE tg_id = $1 FOR UPDATE", body.guest_tg_id)
            if not guest:
                raise HTTPException(status_code=404, detail="Гость не найден")

            cfg = await conn.fetchrow("SELECT * FROM settings WHERE id = 1")

            if body.action == "add_stamp":
                last_stamp = await conn.fetchval("""
                    SELECT created_at FROM transactions
                    WHERE guest_tg_id = $1 AND action_type = 'stamp'
                    ORDER BY created_at DESC LIMIT 1
                """, body.guest_tg_id)
                if last_stamp and (datetime.now(timezone.utc) - last_stamp).total_seconds() < cfg["cooldown_seconds"]:
                    raise HTTPException(status_code=400, detail="Слишком частое начисление по одной карте. Подождите пару минут.")

                if guest["stamps"] >= cfg["stamps_required"]:
                    raise HTTPException(status_code=400, detail="У гостя уже накоплено 5 штампов — сначала выдайте 6-й кофе в подарок!")

                receipt = body.receipt_ref.strip()
                if receipt:
                    dup = await conn.fetchval("SELECT 1 FROM transactions WHERE receipt_ref = $1", receipt)
                    if dup:
                        raise HTTPException(status_code=400, detail="По этому номеру чека штамп уже начислялся!")

                new_stamps = guest["stamps"] + 1
                await conn.execute("""
                    UPDATE users SET stamps = $1, total_stamps = total_stamps + 1, last_visit_at = NOW()
                    WHERE tg_id = $2
                """, new_stamps, body.guest_tg_id)
                await conn.execute("""
                    INSERT INTO transactions (guest_tg_id, staff_tg_id, staff_name, staff_role, action_type, delta, receipt_ref, reason)
                    VALUES ($1, $2, $3, $4, 'stamp', 1, $5, 'Кофе с собой')
                """, body.guest_tg_id, staff_id, staff_name, role, receipt or None)

                return {"ok": True, "message": f"Начислен 1 штамп! Теперь: {new_stamps}/{cfg['stamps_required']}"}

            elif body.action == "redeem_gift":
                if guest["stamps"] < cfg["stamps_required"]:
                    raise HTTPException(status_code=400, detail=f"Недостаточно штампов ({guest['stamps']}/{cfg['stamps_required']})")

                await conn.execute("""
                    UPDATE users SET stamps = 0, total_gifts = total_gifts + 1, last_visit_at = NOW()
                    WHERE tg_id = $1
                """, body.guest_tg_id)
                await conn.execute("""
                    INSERT INTO transactions (guest_tg_id, staff_tg_id, staff_name, staff_role, action_type, delta, reason)
                    VALUES ($1, $2, $3, $4, 'gift', -$5, $6)
                """, body.guest_tg_id, staff_id, staff_name, role, cfg["stamps_required"], cfg["gift_title"])

                return {"ok": True, "message": "6-й кофе в подарок выдан! Счётчик штампов обнулён."}

            raise HTTPException(status_code=400, detail="Неизвестное действие")


# --- API Кабинета владельца ---
@app.get("/api/owner/dashboard")
async def owner_dashboard(x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    async with pool.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")

        total_guests = await conn.fetchval("SELECT COUNT(*) FROM users")
        active_cards = await conn.fetchval("SELECT COUNT(*) FROM users WHERE stamps > 0 OR total_gifts > 0")
        new_week = await conn.fetchval("SELECT COUNT(*) FROM users WHERE created_at > NOW() - INTERVAL '7 days'")
        new_month = await conn.fetchval("SELECT COUNT(*) FROM users WHERE created_at > NOW() - INTERVAL '30 days'")
        loyal_guests = await conn.fetchval("SELECT COUNT(*) FROM users WHERE total_stamps >= 3")
        total_stamps = await conn.fetchval("SELECT COALESCE(SUM(total_stamps), 0) FROM users")
        total_gifts = await conn.fetchval("SELECT COALESCE(SUM(total_gifts), 0) FROM users")
        returned_after_miss = await conn.fetchval("""
            SELECT COUNT(*) FROM users
            WHERE last_miss_sent_at IS NOT NULL AND last_visit_at > last_miss_sent_at
        """)
        miss_sent_total = await conn.fetchval("SELECT COUNT(*) FROM users WHERE last_miss_sent_at IS NOT NULL")

        staff_list = await conn.fetch("SELECT tg_id, full_name, role, active FROM staff ORDER BY created_at")
        staff_activity = await conn.fetch("""
            SELECT staff_name, staff_role,
                   COUNT(*) FILTER (WHERE action_type = 'stamp') AS stamps_given,
                   COUNT(*) FILTER (WHERE action_type = 'gift') AS gifts_given
            FROM transactions
            GROUP BY staff_name, staff_role
        """)
        recent_logs = await conn.fetch("""
            SELECT t.id, u.first_name, u.card_code, t.staff_name, t.action_type, t.delta, t.reason, t.created_at
            FROM transactions t JOIN users u ON u.tg_id = t.guest_tg_id
            ORDER BY t.created_at DESC LIMIT 25
        """)

    return {
        "metrics": {
            "total_guests": total_guests,
            "active_cards": active_cards,
            "new_week": new_week,
            "new_month": new_month,
            "loyal_guests": loyal_guests,
            "avg_frequency": round(total_stamps / total_guests, 2) if total_guests else 0,
            "total_stamps": total_stamps,
            "total_gifts": total_gifts,
            "miss_sent_total": miss_sent_total,
            "returned_after_miss": returned_after_miss,
        },
        "staff": [dict(s) for s in staff_list],
        "staff_activity": [dict(a) for a in staff_activity],
        "logs": [dict(l) for l in recent_logs],
    }


class StaffManageReq(BaseModel):
    tg_id: int
    full_name: str
    role: str
    active: bool = True


@app.post("/api/owner/staff")
async def owner_staff(body: StaffManageReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    async with pool.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")
        await conn.execute("""
            INSERT INTO staff (tg_id, full_name, role, active)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (tg_id) DO UPDATE SET full_name = EXCLUDED.full_name, role = EXCLUDED.role, active = EXCLUDED.active
        """, body.tg_id, body.full_name, body.role, body.active)
    return {"ok": True}


class AdjustReq(BaseModel):
    guest_tg_id: int
    delta: int
    reason: str


@app.post("/api/owner/adjust")
async def owner_adjust(body: AdjustReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    if not body.reason.strip():
        raise HTTPException(status_code=400, detail="Укажите причину корректировки")
    async with pool.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")
        guest = await conn.fetchrow("SELECT stamps FROM users WHERE tg_id = $1", body.guest_tg_id)
        if not guest:
            raise HTTPException(status_code=404, detail="Гость не найден")
        new_val = max(0, guest["stamps"] + body.delta)
        await conn.execute("UPDATE users SET stamps = $1 WHERE tg_id = $2", new_val, body.guest_tg_id)
        await conn.execute("""
            INSERT INTO transactions (guest_tg_id, staff_tg_id, staff_name, staff_role, action_type, delta, reason)
            VALUES ($1, $2, 'Владелец', 'owner', 'adjust', $3, $4)
        """, body.guest_tg_id, int(tg_user["id"]), body.delta, body.reason.strip())
    return {"ok": True, "new_stamps": new_val}


class SettingsReq(BaseModel):
    stamps_required: int
    gift_title: str
    rules_text: str
    miss_days: int
    miss_text: str


@app.post("/api/owner/settings")
async def owner_settings(body: SettingsReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    async with pool.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")
        await conn.execute("""
            UPDATE settings SET stamps_required=$1, gift_title=$2, rules_text=$3, miss_days=$4, miss_text=$5
            WHERE id = 1
        """, body.stamps_required, body.gift_title, body.rules_text, body.miss_days, body.miss_text)
    return {"ok": True}


class BroadcastReq(BaseModel):
    text: str


@app.post("/api/owner/broadcast")
async def owner_broadcast(body: BroadcastReq, x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    async with pool.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")
        guests = await conn.fetch("SELECT tg_id FROM users WHERE consent_marketing = TRUE")

    sent = 0
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="☕ Открыть карту гостя", web_app=WebAppInfo(url=WEBAPP_URL or "https://example.com"))],
        [InlineKeyboardButton(text="Отписаться от рассылок", callback_data="unsubscribe_miss")],
    ])
    for g in guests:
        try:
            await bot.send_message(g["tg_id"], body.text, reply_markup=kb)
            sent += 1
            await asyncio.sleep(0.25)
        except Exception:
            pass
    return {"ok": True, "sent": sent}
