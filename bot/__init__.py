from bot.admin_handlers import register_admin_handlers
from bot.general_handlers import register_general_handlers
from bot.group_watcher import register_group_watcher
from bot.url_handlers import register_url_handlers

__all__ = [
    "register_admin_handlers",
    "register_general_handlers",
    "register_group_watcher",
    "register_url_handlers",
]
