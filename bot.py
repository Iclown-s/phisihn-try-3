import asyncio
import re
import base64
import aiohttp
from aiohttp import web
from aiogram import Bot, Dispatcher, F
from aiogram.filters import CommandStart, Command
from aiogram.types import Message
from aiogram.webhook.aiohttp_server import SimpleRequestHandler, setup_application
from config import BOT_TOKEN, VT_API_KEY, GSB_API_KEY
import os

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()

WEBHOOK_PATH = "/webhook"
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "")

URL_PATTERN = re.compile(
    r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[/\w\.-]*(?:\?[^\s]*)?'
)

# ======================
# ПРОВЕРКИ
# ======================
async def check_virustotal(url: str) -> dict | None:
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VT_API_KEY}

    async with aiohttp.ClientSession() as session:
        # Пробуем получить уже готовый отчёт
        async with session.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers
        ) as resp:
            if resp.status == 200:
                data = await resp.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                }

        # Если отчёта нет — отправляем на сканирование
        form = aiohttp.FormData()
        form.add_field("url", url)
        async with session.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data=form
        ) as post_resp:
            if post_resp.status in (200, 201):
                await asyncio.sleep(6)
                async with session.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers=headers
                ) as check_resp:
                    if check_resp.status == 200:
                        data = await check_resp.json()
                        stats = data["data"]["attributes"]["last_analysis_stats"]
                        return {
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "undetected": stats.get("undetected", 0),
                        }
    return None


async def check_google_safe_browsing(url: str) -> dict | None:
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}"
    
    payload = {
        "client": {
            "clientId": "phish-checker-bot",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    async with aiohttp.ClientSession() as session:
        async with session.post(api_url, json=payload) as resp:
            if resp.status == 200:
                data = await resp.json()
                matches = data.get("matches", [])
                if matches:
                    threats = list(set([m["threatType"] for m in matches]))
                    return {"dangerous": True, "threats": threats}
                else:
                    return {"dangerous": False, "threats": []}
    return None


# ======================
# ХЕНДЛЕРЫ
# ======================
@dp.message(CommandStart())
async def cmd_start(message: Message):
    await message.answer(
        "👋 Привет! Я бот для проверки ссылок на фишинг.\n\n"
        "Просто пришли мне любую ссылку, и я проверю её через:\n"
        "• VirusTotal\n"
        "• Google Safe Browsing\n\n"
        "Команда: /check <ссылка>"
    )


@dp.message(Command("check"))
async def cmd_check(message: Message):
    text = message.text or ""
    urls = URL_PATTERN.findall(text)
    if not urls:
        await message.answer("Пришли ссылку после команды.\nПример: /check https://example.com")
        return
    await process_urls(message, urls)


@dp.message(F.text)
async def handle_text(message: Message):
    text = message.text or ""
    urls = URL_PATTERN.findall(text)
    if urls:
        await process_urls(message, urls)


async def process_urls(message: Message, urls: list):
    for url in urls:
        wait_msg = await message.answer(
            f"🔍 Проверяю ссылку...\n<code>{url}</code>",
            parse_mode="HTML"
        )

        # Сначала быстро Google Safe Browsing
        gsb_result = await check_google_safe_browsing(url)

        text = f"🔗 <b>Ссылка:</b>\n<code>{url}</code>\n\n"
        text += "<b>🛡️ Google Safe Browsing:</b>\n"

        if gsb_result:
            if gsb_result["dangerous"]:
                threats = ", ".join(gsb_result["threats"])
                text += f"🚨 <b>ОПАСНО</b>\nТипы угроз: {threats}\n\n"
            else:
                text += "✅ Безопасно\n\n"
        else:
            text += "❌ Не удалось проверить\n\n"

        text += "<b>🦠 VirusTotal:</b>\n⏳ Проверяю..."
        await wait_msg.edit_text(text, parse_mode="HTML", disable_web_page_preview=True)

        # Потом VirusTotal
        vt_result = await check_virustotal(url)

        text = f"🔗 <b>Ссылка:</b>\n<code>{url}</code>\n\n"
        
        text += "<b>🛡️ Google Safe Browsing:</b>\n"
        if gsb_result:
            if gsb_result["dangerous"]:
                threats = ", ".join(gsb_result["threats"])
                text += f"🚨 <b>ОПАСНО</b>\nТипы угроз: {threats}\n\n"
            else:
                text += "✅ Безопасно\n\n"
        else:
            text += "❌ Не удалось проверить\n\n"

        text += "<b>🦠 VirusTotal:</b>\n"
        if vt_result:
            mal = vt_result["malicious"]
            sus = vt_result["suspicious"]
            if mal > 0:
                text += f"🚨 <b>ОПАСНО</b> — {mal} движков\n"
            elif sus > 0:
                text += f"⚠️ <b>Подозрительно</b> — {sus} движков\n"
            else:
                text += "✅ Безопасно\n"
            text += (
                f"• Вредоносных: {mal}\n"
                f"• Подозрительных: {sus}\n"
                f"• Безопасных: {vt_result['harmless']}\n"
                f"• Не обнаружено: {vt_result['undetected']}"
            )
        else:
            text += "❌ Не удалось проверить"

        await wait_msg.edit_text(text, parse_mode="HTML", disable_web_page_preview=True)


# ======================
# ЗАПУСК WEBHOOK
# ======================
async def on_startup(bot: Bot):
    if WEBHOOK_URL:
        await bot.set_webhook(f"{WEBHOOK_URL}{WEBHOOK_PATH}")


async def on_shutdown(bot: Bot):
    await bot.delete_webhook()


def main():
    dp.startup.register(on_startup)
    dp.shutdown.register(on_shutdown)

    app = web.Application()
    webhook_requests_handler = SimpleRequestHandler(
        dispatcher=dp,
        bot=bot,
    )
    webhook_requests_handler.register(app, path=WEBHOOK_PATH)
    setup_application(app, dp, bot=bot)

    web.run_app(app, host="0.0.0.0", port=int(os.getenv("PORT", 8080)))


if __name__ == "__main__":
    main()