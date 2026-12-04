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
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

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


# ---------------------------------------------------------------------------
# Конфигурация
# Переменные Railway читаются при запуске приложения, а не при импорте файла.
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("pashot")

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"

BOT_TOKEN = ""
DATABASE_URL = ""
WEBAPP_URL = ""
QR_SECRET = ""
OWNER_ID = 495931003

CAFE_LOCATION = "г. Анапа, ул. Горького, 6"
CAFE_NAME = "ПАШОТ — ВКУСНО ЗДЕСЬ"

pool: Optional[asyncpg.Pool] = None
bot: Optional[Bot] = None

dp = Dispatcher()
router = Router()


def env_value(name: str, default: str = "") -> str:
    """Безопасно получает строковую переменную окружения."""
    return (os.getenv(name) or default).strip()


def require_database() -> asyncpg.Pool:
    if pool is None:
        raise HTTPException(status_code=503, detail="База данных временно недоступна")
    return pool


# ---------------------------------------------------------------------------
# Проверка подписи Telegram WebApp initData
# ---------------------------------------------------------------------------

def verify_telegram_init_data(init_data: str) -> dict:
    if not init_data or not BOT_TOKEN:
        raise HTTPException(
            status_code=401,
            detail="Отсутствуют данные авторизации Telegram",
        )

    parsed_items = parse_qsl(init_data, keep_blank_values=True)
    parsed = dict(parsed_items)
    received_hash = parsed.pop("hash", None)

    if not received_hash:
        raise HTTPException(
            status_code=401,
            detail="Некорректная подпись Telegram",
        )

    data_check_string = "\n".join(
        f"{key}={value}" for key, value in sorted(parsed.items())
    )

    secret_key = hmac.new(
        b"WebAppData",
        BOT_TOKEN.encode("utf-8"),
        hashlib.sha256,
    ).digest()

    calculated_hash = hmac.new(
        secret_key,
        data_check_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        raise HTTPException(
            status_code=401,
            detail="Ошибка проверки подписи Telegram",
        )

    try:
        auth_date = int(parsed.get("auth_date", "0"))
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=401,
            detail="Некорректная дата авторизации Telegram",
        ) from exc

    now = int(time.time())
    if auth_date <= 0 or auth_date > now + 60 or now - auth_date > 86400:
        raise HTTPException(
            status_code=401,
            detail="Сессия устарела, откройте карту заново",
        )

    user_raw = parsed.get("user")
    if not user_raw:
        raise HTTPException(
            status_code=401,
            detail="Данные пользователя не переданы",
        )

    try:
        user = json.loads(user_raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=401,
            detail="Некорректные данные пользователя Telegram",
        ) from exc

    if not isinstance(user, dict) or not user.get("id"):
        raise HTTPException(
            status_code=401,
            detail="В данных Telegram отсутствует ID пользователя",
        )

    return user


# ---------------------------------------------------------------------------
# Генерация и проверка динамического QR-кода
# ---------------------------------------------------------------------------

def make_qr_token(tg_id: int) -> str:
    if not QR_SECRET:
        raise HTTPException(status_code=503, detail="QR-сервис ещё не настроен")

    timestamp = int(time.time())
    nonce = secrets.token_hex(4)
    payload = f"{tg_id}:{timestamp}:{nonce}"

    signature = hmac.new(
        QR_SECRET.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]

    return f"PSH:{payload}:{signature}"


def verify_qr_token(token: str) -> int:
    if not QR_SECRET:
        raise HTTPException(status_code=503, detail="QR-сервис ещё не настроен")

    try:
        prefix, tg_str, timestamp_str, nonce, signature = token.strip().split(":")

        if prefix != "PSH":
            raise ValueError("Недействительный QR-код")

        tg_id = int(tg_str)
        timestamp = int(timestamp_str)

        if tg_id <= 0 or not nonce:
            raise ValueError("Недействительный QR-код")

        payload = f"{tg_str}:{timestamp_str}:{nonce}"
        expected_signature = hmac.new(
            QR_SECRET.encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:16]

        if not hmac.compare_digest(signature, expected_signature):
            raise ValueError("Недействительный QR-код")

        if abs(time.time() - timestamp) > 60:
            raise HTTPException(
                status_code=400,
                detail=(
                    "QR-код устарел. Попросите гостя обновить экран "
                    "и показать новый код."
                ),
            )

        return tg_id

    except HTTPException:
        raise
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400,
            detail="Недействительный QR-код",
        ) from exc


# ---------------------------------------------------------------------------
# Инициализация PostgreSQL и совместимые миграции
# ---------------------------------------------------------------------------

async def init_db() -> None:
    db = require_database()

    async with db.acquire() as conn:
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
            )
        """)

        await conn.execute("""
            CREATE TABLE IF NOT EXISTS staff (
                tg_id BIGINT PRIMARY KEY,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('owner', 'barista', 'waiter')),
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        await conn.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id SERIAL PRIMARY KEY,
                guest_tg_id BIGINT NOT NULL REFERENCES users(tg_id),
                staff_tg_id BIGINT NOT NULL,
                staff_name TEXT NOT NULL,
                staff_role TEXT NOT NULL,
                action_type TEXT NOT NULL,
                delta INT NOT NULL,
                receipt_ref TEXT,
                reason TEXT,
                location TEXT NOT NULL DEFAULT 'г. Анапа, ул. Горького, 6',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        await conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                id INT PRIMARY KEY DEFAULT 1,
                stamps_required INT NOT NULL DEFAULT 5,
                gift_title TEXT NOT NULL DEFAULT '6-й кофейный напиток с собой в подарок',
                rules_text TEXT NOT NULL DEFAULT
                    '1 кофе с собой = 1 штамп. Накопите 5 штампов и получите 6-й кофейный напиток в подарок! После получения подарка цикл штампов начинается заново. Точка действия: г. Анапа, ул. Горького, 6.',
                miss_days INT NOT NULL DEFAULT 10,
                miss_text TEXT NOT NULL DEFAULT
                    'Давно вас не видели в ПАШОТ! 🧡 У нас всегда есть повод встретиться: любимые завтраки, вкусный кофе и приятная атмосфера. Заглядывайте в гости — для вас приготовлен небольшой бонус!',
                cooldown_seconds INT NOT NULL DEFAULT 120
            )
        """)

        await conn.execute("""
            CREATE TABLE IF NOT EXISTS promos (
                id SERIAL PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        await conn.execute("""
            CREATE TABLE IF NOT EXISTS used_nonces (
                nonce TEXT PRIMARY KEY,
                used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        # Миграции для уже существующей базы: добавляют недостающие поля,
        # не удаляя накопленные данные.
        await conn.execute("""
            ALTER TABLE users
                ADD COLUMN IF NOT EXISTS username TEXT,
                ADD COLUMN IF NOT EXISTS first_name TEXT,
                ADD COLUMN IF NOT EXISTS last_name TEXT,
                ADD COLUMN IF NOT EXISTS card_code TEXT,
                ADD COLUMN IF NOT EXISTS stamps INT NOT NULL DEFAULT 0,
                ADD COLUMN IF NOT EXISTS total_stamps INT NOT NULL DEFAULT 0,
                ADD COLUMN IF NOT EXISTS total_gifts INT NOT NULL DEFAULT 0,
                ADD COLUMN IF NOT EXISTS consent_marketing BOOLEAN DEFAULT NULL,
                ADD COLUMN IF NOT EXISTS consent_updated_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS last_visit_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS last_miss_sent_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        """)

        await conn.execute("""
            ALTER TABLE settings
                ADD COLUMN IF NOT EXISTS stamps_required INT NOT NULL DEFAULT 5,
                ADD COLUMN IF NOT EXISTS gift_title TEXT NOT NULL DEFAULT '6-й кофейный напиток с собой в подарок',
                ADD COLUMN IF NOT EXISTS rules_text TEXT NOT NULL DEFAULT '1 кофе с собой = 1 штамп. Накопите 5 штампов и получите 6-й кофейный напиток в подарок!',
                ADD COLUMN IF NOT EXISTS miss_days INT NOT NULL DEFAULT 10,
                ADD COLUMN IF NOT EXISTS miss_text TEXT NOT NULL DEFAULT 'Давно вас не видели в ПАШОТ! 🧡',
                ADD COLUMN IF NOT EXISTS cooldown_seconds INT NOT NULL DEFAULT 120
        """)

        await conn.execute("""
            ALTER TABLE transactions
                ADD COLUMN IF NOT EXISTS receipt_ref TEXT,
                ADD COLUMN IF NOT EXISTS reason TEXT,
                ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT 'г. Анапа, ул. Горького, 6',
                ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        """)

        await conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_card_code
            ON users (card_code)
            WHERE card_code IS NOT NULL
        """)

        await conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_receipt
            ON transactions (receipt_ref)
            WHERE receipt_ref IS NOT NULL AND receipt_ref <> ''
        """)

        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_transactions_guest_created
            ON transactions (guest_tg_id, created_at DESC)
        """)

        await conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_used_nonces_used_at
            ON used_nonces (used_at)
        """)

        await conn.execute("""
            INSERT INTO settings (id)
            VALUES (1)
            ON CONFLICT (id) DO NOTHING
        """)

        await conn.execute("""
            INSERT INTO staff (tg_id, full_name, role, active)
            VALUES ($1, 'Владелец ПАШОТ', 'owner', TRUE)
            ON CONFLICT (tg_id)
            DO UPDATE SET role = 'owner', active = TRUE
        """, OWNER_ID)


async def ensure_user(conn: asyncpg.Connection, tg_user: dict) -> asyncpg.Record:
    tg_id = int(tg_user["id"])
    first_name = str(tg_user.get("first_name") or "Гость")
    last_name = str(tg_user.get("last_name") or "")
    username = str(tg_user.get("username") or "")

    # Сохраняем привычный формат номера карты, используемый текущим Mini App.
    card_code = f"PSH-{str(tg_id)[-6:]}"

    await conn.execute("""
        INSERT INTO users (tg_id, username, first_name, last_name, card_code)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (tg_id) DO UPDATE SET
            username = EXCLUDED.username,
            first_name = EXCLUDED.first_name,
            last_name = EXCLUDED.last_name
    """, tg_id, username, first_name, last_name, card_code)

    user = await conn.fetchrow(
        "SELECT * FROM users WHERE tg_id = $1",
        tg_id,
    )
    if user is None:
        raise RuntimeError("Не удалось создать или получить карточку гостя")

    return user


async def get_role(conn: asyncpg.Connection, tg_id: int) -> str:
    if tg_id == OWNER_ID:
        return "owner"

    row = await conn.fetchrow(
        "SELECT role, active FROM staff WHERE tg_id = $1",
        tg_id,
    )

    if row and row["active"]:
        return row["role"]

    return "guest"


# ---------------------------------------------------------------------------
# Telegram-бот: старт, согласие, отписка
# --------------------------------------------------------------------------------------

@router.message(CommandStart())
async def cmd_start(message: Message):
    if pool is None:
        await message.answer("Сервис запускается. Попробуйте ещё раз через минуту.")
        return

    if message.from_user is None:
        await message.answer("Не удалось определить пользователя Telegram.")
        return

    async with pool.acquire() as conn:
        user = await ensure_user(conn, {
            "id": message.from_user.id,
            "first_name": message.from_user.first_name,
            "last_name": message.from_user.last_name or "",
            "username": message.from_user.username or "",
        })

    if user["consent_marketing"] is None:
        keyboard = InlineKeyboardMarkup(inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Согласен получать бонусы и новости",
                    callback_data="consent_yes",
                )
            ],
            [
                InlineKeyboardButton(
                    text="Без рассылок, только карта",
                    callback_data="consent_no",
                )
            ],
        ])

        await message.answer(
            f"Добро пожаловать в <b>{CAFE_NAME}</b>! ☕\n"
            f"📍 {CAFE_LOCATION}\n\n"
            "Здесь живёт ваша цифровая карта гостя:\n"
            "• <b>1 кофе с собой = 1 штамп</b>\n"
            "• <b>5 штампов = 6-й кофе в подарок</b>\n\n"
            "Разрешите отправлять вам персональные бонусы и напоминания от кафе?",
            reply_markup=keyboard,
            parse_mode="HTML",
        )
    else:
        await send_card_button(message)


async def send_card_button(target) -> None:
    if not WEBAPP_URL:
        text = "Карта гостя временно недоступна. Попробуйте немного позже."
        if isinstance(target, CallbackQuery):
            if target.message:
                await target.message.answer(text)
        else:
            await target.answer(text)
        return

    keyboard = InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(
                text="☕ Открыть карту гостя",
                web_app=WebAppInfo(url=WEBAPP_URL),
            )
        ]
    ])

    text = f"<b>{CAFE_NAME}</b>\nВаша персональная карта гостя готова:"

    if isinstance(target, CallbackQuery):
        if target.message:
            await target.message.answer(
                text,
                reply_markup=keyboard,
                parse_mode="HTML",
            )
    else:
        await target.answer(
            text,
            reply_markup=keyboard,
            parse_mode="HTML",
        )


@router.callback_query(F.data.in_({"consent_yes", "consent_no"}))
async def cb_consent(call: CallbackQuery):
    if pool is None:
        await call.answer("Сервис временно недоступен", show_alert=True)
        return

    agreed = call.data == "consent_yes"

    async with pool.acquire() as conn:
        await conn.execute("""
            UPDATE users
            SET consent_marketing = $1, consent_updated_at = NOW()
            WHERE tg_id = $2
        """, agreed, call.from_user.id)

    await call.answer("Выбор сохранён!")
    await send_card_button(call)


@router.callback_query(F.data == "unsubscribe_miss")
async def cb_unsubscribe(call: CallbackQuery):
    if pool is None:
        await call.answer("Сервис временно недоступен", show_alert=True)
        return

    async with pool.acquire() as conn:
        await conn.execute("""
            UPDATE users
            SET consent_marketing = FALSE, consent_updated_at = NOW()
            WHERE tg_id = $1
        """, call.from_user.id)

    await call.answer("Вы отписались от рассылок", show_alert=True)

    if call.message:
        try:
            await call.message.edit_reply_markup(reply_markup=None)
        except Exception:
            logger.warning("Не удалось убрать клавиатуру после отписки")


# ---------------------------------------------------------------------------
# Фоновая рассылка «Скучаем»
# ---------------------------------------------------------------------------

async def miss_you_worker() -> None:
    while True:
        try:
            await asyncio.sleep(3600)

            current_pool = pool
            current_bot = bot
            if current_pool is None or current_bot is None:
                continue

            async with current_pool.acquire() as conn:
                cfg = await conn.fetchrow(
                    "SELECT * FROM settings WHERE id = 1"
                )
                if cfg is None:
                    continue

                guests = await conn.fetch("""
                    SELECT tg_id
                    FROM users
                    WHERE consent_marketing = TRUE
                      AND last_visit_at IS NOT NULL
                      AND last_visit_at < NOW() - make_interval(days => $1)
                      AND (
                          last_miss_sent_at IS NULL
                          OR last_miss_sent_at < NOW() - make_interval(days => $1)
                      )
                    ORDER BY last_visit_at ASC
                    LIMIT 30
                """, int(cfg["miss_days"]))

                keyboard = InlineKeyboardMarkup(inline_keyboard=[
                    [
                        InlineKeyboardButton(
                            text="☕ Открыть карту гостя",
                            web_app=WebAppInfo(url=WEBAPP_URL),
                        )
                    ],
                    [
                        InlineKeyboardButton(
                            text="Отписаться от напоминаний",
                            callback_data="unsubscribe_miss",
                        )
                    ],
                ])

                for guest in guests:
                    try:
                        await current_bot.send_message(
                            guest["tg_id"],
                            cfg["miss_text"],
                            reply_markup=keyboard,
                        )

                        await conn.execute("""
                            UPDATE users
                            SET last_miss_sent_at = NOW()
                            WHERE tg_id = $1
                        """, guest["tg_id"])

                        await asyncio.sleep(0.3)

                    except Exception:
                        logger.exception(
                            "Не удалось отправить напоминание пользователю %s",
                            guest["tg_id"],
                        )

                # Старые nonce больше не нужны для защиты короткоживущих QR-кодов.
                await conn.execute("""
                    DELETE FROM used_nonces
                    WHERE used_at < NOW() - INTERVAL '7 days'
                """)

        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Ошибка фоновой рассылки")


# Роутер регистрируется один раз.
dp.include_router(router)


# ---------------------------------------------------------------------------
# Жизненный цикл FastAPI и запуск Telegram-бота
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global pool, bot, BOT_TOKEN, DATABASE_URL, WEBAPP_URL, QR_SECRET, OWNER_ID

    polling_task = None
    worker_task = None

    try:
        # Читаем все переменные непосредственно из окружения Railway.
        BOT_TOKEN = env_value("BOT_TOKEN") or env_value("TELEGRAM_BOT_TOKEN")
        DATABASE_URL = env_value("DATABASE_URL")
        WEBAPP_URL = env_value("WEBAPP_URL")

        owner_raw = env_value("OWNER_ID", "495931003")
        try:
            OWNER_ID = int(owner_raw)
        except ValueError as exc:
            raise RuntimeError(
                "OWNER_ID должен содержать числовой Telegram ID"
            ) from exc

        if DATABASE_URL.startswith("postgres://"):
            DATABASE_URL = DATABASE_URL.replace(
                "postgres://",
                "postgresql://",
                1,
            )

        logger.info(
            "Environment check: BOT_TOKEN=%s, DATABASE_URL=%s, WEBAPP_URL=%s, OWNER_ID=%s",
            bool(BOT_TOKEN),
            bool(DATABASE_URL),
            bool(WEBAPP_URL),
            OWNER_ID,
        )

        missing = []
        if not BOT_TOKEN:
            missing.append("BOT_TOKEN")
        if not DATABASE_URL:
            missing.append("DATABASE_URL")
        if not WEBAPP_URL:
            missing.append("WEBAPP_URL")

        if missing:
            raise RuntimeError(
                "В Railway не переданы обязательные переменные: "
                + ", ".join(missing)
                + ". Проверьте Variables именно у сервиса приложения."
            )

        parsed_webapp_url = urlsplit(WEBAPP_URL)
        if parsed_webapp_url.scheme != "https" or not parsed_webapp_url.netloc:
            raise RuntimeError(
                "WEBAPP_URL должен быть полным HTTPS-адресом Mini App"
            )

        configured_qr_secret = env_value("QR_SECRET")
        QR_SECRET = (
            configured_qr_secret
            or hashlib.sha256(
                f"{BOT_TOKEN}:pashot-qr".encode("utf-8")
            ).hexdigest()
        )

        # Сначала проверяем токен Telegram. Сам токен в логи не выводится.
        bot = Bot(token=BOT_TOKEN)
        bot_info = await bot.get_me()
        logger.info(
            "Telegram authorization successful: @%s (id=%s)",
            bot_info.username,
            bot_info.id,
        )

        # Затем подключаем PostgreSQL и создаём/обновляем структуру базы.
        pool = await asyncpg.create_pool(
            dsn=DATABASE_URL,
            min_size=1,
            max_size=10,
            command_timeout=30,
        )
        await init_db()
        logger.info("PostgreSQL connection and database initialization successful")

        # Запускаем polling отдельно от FastAPI. Сигналами завершения управляет Uvicorn.
        polling_task = asyncio.create_task(
            dp.start_polling(
                bot,
                handle_signals=False,
                allowed_updates=dp.resolve_used_update_types(),
            ),
            name="telegram-polling",
        )
        worker_task = asyncio.create_task(
            miss_you_worker(),
            name="miss-you-worker",
        )

        await asyncio.sleep(0)
        if polling_task.done():
            # Если polling завершился сразу с ошибкой, не оставляем приложение
            # работающим без Telegram-бота.
            await polling_task

        logger.info("PASHOT application started successfully")
        yield

    except Exception:
        logger.exception("Application startup or runtime error")
        raise

    finally:
        tasks = [
            task
            for task in (polling_task, worker_task)
            if task is not None
        ]

        for task in tasks:
            if not task.done():
                task.cancel()

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        if bot is not None:
            try:
                await bot.session.close()
            except Exception:
                logger.exception("Ошибка при закрытии сессии Telegram")
            bot = None

        if pool is not None:
            try:
                await pool.close()
            except Exception:
                logger.exception("Ошибка при закрытии пула PostgreSQL")
            pool = None

        logger.info("PASHOT application stopped")


app = FastAPI(
    title="PASHOT Loyalty API",
    version="1.0.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Служебные маршруты и главная страница Mini App
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "database": pool is not None,
        "bot": bot is not None,
    }


@app.get("/")
async def index():
    if not INDEX_FILE.is_file():
        raise HTTPException(
            status_code=404,
            detail="Файл index.html не найден в проекте",
        )
    return FileResponse(str(INDEX_FILE))


# ---------------------------------------------------------------------------
# API Mini App
# ---------------------------------------------------------------------------

@app.get("/api/me")
async def api_me(x_telegram_init_data: str = Header(default="")):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    db = require_database()

    async with db.acquire() as conn:
        user = await ensure_user(conn, tg_user)
        role = await get_role(conn, int(user["tg_id"]))
        cfg = await conn.fetchrow(
            "SELECT * FROM settings WHERE id = 1"
        )

        history = await conn.fetch("""
            SELECT action_type, delta, staff_name, reason, created_at
            FROM transactions
            WHERE guest_tg_id = $1
            ORDER BY created_at DESC
            LIMIT 20
        """, user["tg_id"])

        promos = await conn.fetch("""
            SELECT id, title, description
            FROM promos
            WHERE active = TRUE
            ORDER BY id DESC
        """)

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
        "qr_token": make_qr_token(int(user["tg_id"])),
        "settings": dict(cfg) if cfg else {},
        "history": [dict(item) for item in history],
        "promos": [dict(item) for item in promos],
        "cafe": {
            "name": CAFE_NAME,
            "location": CAFE_LOCATION,
        },
    }


class ConsentReq(BaseModel):
    consent: bool


@app.post("/api/consent")
async def api_consent(
    body: ConsentReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    db = require_database()

    async with db.acquire() as conn:
        await ensure_user(conn, tg_user)
        await conn.execute("""
            UPDATE users
            SET consent_marketing = $1, consent_updated_at = NOW()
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
async def staff_lookup(
    body: LookupReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    staff_id = int(tg_user["id"])
    db = require_database()

    query = body.query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="Введите код карты или имя гостя")

    async with db.acquire() as conn:
        role = await get_role(conn, staff_id)

        if role not in ("owner", "barista", "waiter"):
            raise HTTPException(
                status_code=403,
                detail="Нет прав сотрудника",
            )

        if query.startswith("PSH:"):
            guest_id = verify_qr_token(query)
            guest = await conn.fetchrow(
                "SELECT * FROM users WHERE tg_id = $1",
                guest_id,
            )
        else:
            if role == "barista":
                raise HTTPException(
                    status_code=403,
                    detail="Бариста сканирует только QR-код гостя",
                )

            guest = await conn.fetchrow("""
                SELECT *
                FROM users
                WHERE UPPER(card_code) = UPPER($1)
                   OR first_name ILIKE $2
                ORDER BY last_visit_at DESC NULLS LAST
                LIMIT 1
            """, query, f"%{query}%")

        if not guest:
            raise HTTPException(
                status_code=404,
                detail="Карта гостя не найдена",
            )

        cfg = await conn.fetchrow(
            "SELECT * FROM settings WHERE id = 1"
        )
        if cfg is None:
            raise HTTPException(
                status_code=500,
                detail="Настройки программы лояльности не найдены",
            )

        return {
            "guest": {
                "tg_id": guest["tg_id"],
                "name": f"{guest['first_name']} {guest['last_name']}".strip(),
                "card_code": guest["card_code"],
                "stamps": guest["stamps"],
                "total_gifts": guest["total_gifts"],
                "gift_available": guest["stamps"] >= cfg["stamps_required"],
                "gift_title": cfg["gift_title"],
                "stamps_required": cfg["stamps_required"],
            }
        }


class StampActionReq(BaseModel):
    guest_tg_id: int
    action: str
    receipt_ref: str = ""
    qr_nonce: str = ""


@app.post("/api/staff/action")
async def staff_action(
    body: StampActionReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    staff_id = int(tg_user["id"])
    db = require_database()

    if body.action not in ("add_stamp", "redeem_gift"):
        raise HTTPException(status_code=400, detail="Неизвестное действие")

    async with db.acquire() as conn:
        role = await get_role(conn, staff_id)

        if role not in ("owner", "barista", "waiter"):
            raise HTTPException(
                status_code=403,
                detail="Нет прав сотрудника",
            )

        staff_row = await conn.fetchrow(
            "SELECT full_name FROM staff WHERE tg_id = $1",
            staff_id,
        )
        staff_name = (
            staff_row["full_name"]
            if staff_row
            else str(tg_user.get("first_name") or "Сотрудник")
        )

        async with conn.transaction():
            if body.qr_nonce.strip():
                inserted_nonce = await conn.fetchval("""
                    INSERT INTO used_nonces (nonce)
                    VALUES ($1)
                    ON CONFLICT (nonce) DO NOTHING
                    RETURNING nonce
                """, body.qr_nonce.strip())

                if inserted_nonce is None:
                    raise HTTPException(
                        status_code=400,
                        detail="Этот QR-код уже использован",
                    )

            guest = await conn.fetchrow("""
                SELECT *
                FROM users
                WHERE tg_id = $1
                FOR UPDATE
            """, body.guest_tg_id)

            if not guest:
                raise HTTPException(
                    status_code=404,
                    detail="Гость не найден",
                )

            cfg = await conn.fetchrow(
                "SELECT * FROM settings WHERE id = 1"
            )
            if cfg is None:
                raise HTTPException(
                    status_code=500,
                    detail="Настройки программы лояльности не найдены",
                )

            if body.action == "add_stamp":
                last_stamp = await conn.fetchval("""
                    SELECT created_at
                    FROM transactions
                    WHERE guest_tg_id = $1
                      AND action_type = 'stamp'
                    ORDER BY created_at DESC
                    LIMIT 1
                """, body.guest_tg_id)

                if last_stamp:
                    elapsed = (
                        datetime.now(timezone.utc) - last_stamp
                    ).total_seconds()
                    if elapsed < int(cfg["cooldown_seconds"]):
                        raise HTTPException(
                            status_code=400,
                            detail=(
                                "Слишком частое начисление по одной карте. "
                                "Подождите пару минут."
                            ),
                        )

                if guest["stamps"] >= cfg["stamps_required"]:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            f"У гостя уже накоплено {cfg['stamps_required']} штампов — "
                            "сначала выдайте подарок."
                        ),
                    )

                receipt = body.receipt_ref.strip()
                if receipt:
                    duplicate = await conn.fetchval(
                        "SELECT 1 FROM transactions WHERE receipt_ref = $1",
                        receipt,
                    )
                    if duplicate:
                        raise HTTPException(
                            status_code=400,
                            detail="По этому номеру чека штамп уже начислялся",
                        )

                new_stamps = guest["stamps"] + 1

                await conn.execute("""
                    UPDATE users
                    SET stamps = $1,
                        total_stamps = total_stamps + 1,
                        last_visit_at = NOW()
                    WHERE tg_id = $2
                """, new_stamps, body.guest_tg_id)

                await conn.execute("""
                    INSERT INTO transactions (
                        guest_tg_id,
                        staff_tg_id,
                        staff_name,
                        staff_role,
                        action_type,
                        delta,
                        receipt_ref,
                        reason
                    )
                    VALUES ($1, $2, $3, $4, 'stamp', 1, $5, 'Кофе с собой')
                """, body.guest_tg_id, staff_id, staff_name, role, receipt or None)

                return {
                    "ok": True,
                    "message": (
                        f"Начислен 1 штамп! Теперь: "
                        f"{new_stamps}/{cfg['stamps_required']}"
                    ),
                }

            if body.action == "redeem_gift":
                if guest["stamps"] < cfg["stamps_required"]:
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            f"Недостаточно штампов "
                            f"({guest['stamps']}/{cfg['stamps_required']})"
                        ),
                    )

                await conn.execute("""
                    UPDATE users
                    SET stamps = 0,
                        total_gifts = total_gifts + 1,
                        last_visit_at = NOW()
                    WHERE tg_id = $1
                """, body.guest_tg_id)

                await conn.execute("""
                    INSERT INTO transactions (
                        guest_tg_id,
                        staff_tg_id,
                        staff_name,
                        staff_role,
                        action_type,
                        delta,
                        reason
                    )
                    VALUES ($1, $2, $3, $4, 'gift', $5, $6)
                """, body.guest_tg_id, staff_id, staff_name, role,
                     -int(cfg["stamps_required"]), cfg["gift_title"])

                return {
                    "ok": True,
                    "message": (
                        f"{cfg['gift_title']} выдан! "
                        "Счётчик штампов обнулён."
                    ),
                }


# ---------------------------------------------------------------------------
# API кабинета владельца
# ---------------------------------------------------------------------------

@app.get("/api/owner/dashboard")
async def owner_dashboard(
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)
    db = require_database()

    async with db.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")

        total_guests = await conn.fetchval("SELECT COUNT(*) FROM users")

        active_cards = await conn.fetchval("""
            SELECT COUNT(*)
            FROM users
            WHERE stamps > 0 OR total_gifts > 0
        """)

        new_week = await conn.fetchval("""
            SELECT COUNT(*)
            FROM users
            WHERE created_at > NOW() - INTERVAL '7 days'
        """)

        new_month = await conn.fetchval("""
            SELECT COUNT(*)
            FROM users
            WHERE created_at > NOW() - INTERVAL '30 days'
        """)

        loyal_guests = await conn.fetchval("""
            SELECT COUNT(*)
            FROM users
            WHERE total_stamps >= 3
        """)

        total_stamps = await conn.fetchval("""
            SELECT COALESCE(SUM(total_stamps), 0)
            FROM users
        """)

        total_gifts = await conn.fetchval("""
            SELECT COALESCE(SUM(total_gifts), 0)
            FROM users
        """)

        returned_after_miss = await conn.fetchval("""
            SELECT COUNT(*)
            FROM users
            WHERE last_miss_sent_at IS NOT NULL
              AND last_visit_at > last_miss_sent_at
        """)

        miss_sent_total = await conn.fetchval("""
            SELECT COUNT(*)
            FROM users
            WHERE last_miss_sent_at IS NOT NULL
        """)

        staff_list = await conn.fetch("""
            SELECT tg_id, full_name, role, active
            FROM staff
            ORDER BY created_at
        """)

        staff_activity = await conn.fetch("""
            SELECT
                staff_name,
                staff_role,
                COUNT(*) FILTER (WHERE action_type = 'stamp') AS stamps_given,
                COUNT(*) FILTER (WHERE action_type = 'gift') AS gifts_given
            FROM transactions
            GROUP BY staff_name, staff_role
        """)

        recent_logs = await conn.fetch("""
            SELECT
                t.id,
                u.first_name,
                u.card_code,
                t.staff_name,
                t.action_type,
                t.delta,
                t.reason,
                t.created_at
            FROM transactions t
            JOIN users u ON u.tg_id = t.guest_tg_id
            ORDER BY t.created_at DESC
            LIMIT 25
        """)

    return {
        "metrics": {
            "total_guests": total_guests,
            "active_cards": active_cards,
            "new_week": new_week,
            "new_month": new_month,
            "loyal_guests": loyal_guests,
            "avg_frequency": (
                round(total_stamps / total_guests, 2)
                if total_guests
                else 0
            ),
            "total_stamps": total_stamps,
            "total_gifts": total_gifts,
            "miss_sent_total": miss_sent_total,
            "returned_after_miss": returned_after_miss,
        },
        "staff": [dict(item) for item in staff_list],
        "staff_activity": [dict(item) for item in staff_activity],
        "logs": [dict(item) for item in recent_logs],
    }


class StaffManageReq(BaseModel):
    tg_id: int
    full_name: str
    role: str
    active: bool = True


@app.post("/api/owner/staff")
async def owner_staff(
    body: StaffManageReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)

    if body.role not in ("owner", "barista", "waiter"):
        raise HTTPException(
            status_code=400,
            detail="Недопустимая роль сотрудника",
        )

    full_name = body.full_name.strip()
    if not full_name:
        raise HTTPException(status_code=400, detail="Укажите имя сотрудника")

    db = require_database()

    async with db.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")

        await conn.execute("""
            INSERT INTO staff (tg_id, full_name, role, active)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (tg_id)
            DO UPDATE SET
                full_name = EXCLUDED.full_name,
                role = EXCLUDED.role,
                active = EXCLUDED.active
        """, body.tg_id, full_name, body.role, body.active)

    return {"ok": True}


class AdjustReq(BaseModel):
    guest_tg_id: int
    delta: int
    reason: str


@app.post("/api/owner/adjust")
async def owner_adjust(
    body: AdjustReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)

    reason = body.reason.strip()
    if not reason:
        raise HTTPException(
            status_code=400,
            detail="Укажите причину корректировки",
        )

    if body.delta == 0:
        raise HTTPException(
            status_code=400,
            detail="Изменение количества штампов не может быть равно нулю",
        )

    db = require_database()

    async with db.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")

        async with conn.transaction():
            guest = await conn.fetchrow("""
                SELECT stamps
                FROM users
                WHERE tg_id = $1
                FOR UPDATE
            """, body.guest_tg_id)

            if not guest:
                raise HTTPException(status_code=404, detail="Гость не найден")

            new_value = max(0, guest["stamps"] + body.delta)

            await conn.execute("""
                UPDATE users
                SET stamps = $1
                WHERE tg_id = $2
            """, new_value, body.guest_tg_id)

            await conn.execute("""
                INSERT INTO transactions (
                    guest_tg_id,
                    staff_tg_id,
                    staff_name,
                    staff_role,
                    action_type,
                    delta,
                    reason
                )
                VALUES ($1, $2, 'Владелец', 'owner', 'adjust', $3, $4)
            """, body.guest_tg_id, int(tg_user["id"]), body.delta, reason)

    return {"ok": True, "new_stamps": new_value}


class SettingsReq(BaseModel):
    stamps_required: int
    gift_title: str
    rules_text: str
    miss_days: int
    miss_text: str


@app.post("/api/owner/settings")
async def owner_settings(
    body: SettingsReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)

    if body.stamps_required < 1 or body.miss_days < 1:
        raise HTTPException(
            status_code=400,
            detail="Количество штампов и дней должно быть больше нуля",
        )

    if not body.gift_title.strip() or not body.rules_text.strip() or not body.miss_text.strip():
        raise HTTPException(
            status_code=400,
            detail="Название подарка, правила и текст рассылки не должны быть пустыми",
        )

    db = require_database()

    async with db.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")

        await conn.execute("""
            UPDATE settings
            SET stamps_required = $1,
                gift_title = $2,
                rules_text = $3,
                miss_days = $4,
                miss_text = $5
            WHERE id = 1
        """, body.stamps_required, body.gift_title.strip(),
             body.rules_text.strip(), body.miss_days, body.miss_text.strip())

    return {"ok": True}


class BroadcastReq(BaseModel):
    text: str


@app.post("/api/owner/broadcast")
async def owner_broadcast(
    body: BroadcastReq,
    x_telegram_init_data: str = Header(default=""),
):
    tg_user = verify_telegram_init_data(x_telegram_init_data)

    message_text = body.text.strip()
    if not message_text:
        raise HTTPException(
            status_code=400,
            detail="Текст рассылки не может быть пустым",
        )

    db = require_database()
    current_bot = bot

    if current_bot is None:
        raise HTTPException(status_code=503, detail="Telegram-бот недоступен")

    async with db.acquire() as conn:
        if await get_role(conn, int(tg_user["id"])) != "owner":
            raise HTTPException(status_code=403, detail="Только для владельца")

        guests = await conn.fetch("""
            SELECT tg_id
            FROM users
            WHERE consent_marketing = TRUE
        """)

    keyboard = InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(
                text="☕ Открыть карту гостя",
                web_app=WebAppInfo(url=WEBAPP_URL),
            )
        ],
        [
            InlineKeyboardButton(
                text="Отписаться от рассылок",
                callback_data="unsubscribe_miss",
            )
        ],
    ])

    sent = 0
    failed = 0

    for guest in guests:
        try:
            await current_bot.send_message(
                guest["tg_id"],
                message_text,
                reply_markup=keyboard,
            )
            sent += 1
            await asyncio.sleep(0.25)

        except Exception:
            failed += 1
            logger.exception(
                "Ошибка массовой рассылки пользователю %s",
                guest["tg_id"],
            )

    return {
        "ok": True,
        "sent": sent,
        "failed": failed,
    }
