# Cheater Exposed Scanner_final_pro_discord_slash.py
# Cheater Exposed Scanner — final pro edition (Purple / neon/cyber theme)
# Requirements:
#   pip install PySide6 discord.py psutil PyNaCl
#
# Put your DISCORD_TOKEN below before running.

import sys
import os
import string
import threading
import subprocess
import datetime
import queue
import time
import os
import datetime
import threading
import queue
import platform
import psutil
import traceback
import winreg
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QLabel, QPushButton, QTextEdit, QProgressBar
from PyQt6.QtGui import QFont
from PyQt6.QtCore import QMetaObject, Qt, Q_ARG 
import json
import hashlib
import asyncio
import os, datetime, threading, traceback, queue, platform, psutil
from discord_webhook import DiscordWebhook, DiscordEmbed
import winreg
import psutil
import shutil
import logging
from pathlib import Path
from collections import defaultdict
from typing import Optional, Tuple

import traceback
import datetime
import threading
import queue
import discord
import asyncio
import logging

intents = discord.Intents.default()
client = discord.Client(intents=intents)



class SignatureMatcher:
    def __init__(self, signature_dict):
        self.signature_dict = signature_dict

    def find_matches(self, filename):
        """Finder matches for et filnavn og returnerer altid en liste af dicts."""
        filename_lower = filename.lower()
        matches = []

        for category, entries in self.signature_dict.items():
            for entry in entries:
                meta = str(entry.get("meta", "")).lower()
                label = str(entry.get("label", "")).lower()
                raw = str(entry.get("raw", "")).lower()

                # Match hvis meta, label eller raw findes i filnavnet
                if any(k and k in filename_lower for k in (meta, label, raw)):
                    matches.append({
                        "category": category,
                        "signature": entry.get("label", entry.get("raw", meta)),
                        "meta": entry.get("meta", "")
                    })
        return matches


import ctypes


class MemoryScanner:
    """Simple, defensive Windows memory scanner that searches readable memory
    regions of running processes for ASCII/latin-1 string signatures.

    Notes / contract:
    - Input: list of string signatures (case-insensitive substring match).
    - Output: list of matches with pid, process name, address and signature.
    - Error modes: AccessDenied and non-readable regions are skipped.
    - This is intentionally conservative (reads only committed readable pages).
    """
    def __init__(self):
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        # constants
        self.PROCESS_QUERY_INFORMATION = 0x0400
        self.PROCESS_VM_READ = 0x0010
        self.MEM_COMMIT = 0x1000
        self.PAGE_READWRITE = 0x04
        self.PAGE_READONLY = 0x02
        self.PAGE_EXECUTE_READ = 0x20
        self.PAGE_EXECUTE_READWRITE = 0x40

        # function prototypes
        self.kernel32.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_uint]
        self.kernel32.OpenProcess.restype = ctypes.c_void_p

        self.kernel32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        self.kernel32.ReadProcessMemory.restype = ctypes.c_int

        self.kernel32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        self.kernel32.VirtualQueryEx.restype = ctypes.c_size_t

        self.kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        self.kernel32.CloseHandle.restype = ctypes.c_int

    def _open_process(self, pid):
        return self.kernel32.OpenProcess(self.PROCESS_QUERY_INFORMATION | self.PROCESS_VM_READ, False, pid)

    def _close_handle(self, handle):
        if handle:
            self.kernel32.CloseHandle(handle)

    def scan_process(self, pid, signatures):
        """Scan a single process's readable memory regions for signatures.

        Returns a list of (address, signature) tuples.
        """
        matches = []
        try:
            handle = self._open_process(pid)
            if not handle:
                return matches

            # MEMORY_BASIC_INFORMATION minimal definition (portable enough)
            class MEMORY_BASIC_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BaseAddress", ctypes.c_size_t),
                    ("AllocationBase", ctypes.c_size_t),
                    ("AllocationProtect", ctypes.c_ulong),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", ctypes.c_ulong),
                    ("Protect", ctypes.c_ulong),
                    ("Type", ctypes.c_ulong),
                ]

            mbi = MEMORY_BASIC_INFORMATION()
            address = 0
            max_address = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8 - 1)) - 1

            while address < max_address:
                ret = self.kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
                if not ret:
                    break

                # Only scan committed, readable pages
                if (mbi.State == self.MEM_COMMIT) and (mbi.Protect & (self.PAGE_READWRITE | self.PAGE_READONLY | self.PAGE_EXECUTE_READ | self.PAGE_EXECUTE_READWRITE)):
                    region_size = mbi.RegionSize
                    try:
                        buf = ctypes.create_string_buffer(region_size)
                        bytes_read = ctypes.c_size_t(0)
                        if self.kernel32.ReadProcessMemory(handle, ctypes.c_void_p(address), buf, region_size, ctypes.byref(bytes_read)):
                            data = buf.raw[:bytes_read.value]
                            # decode as latin-1 to preserve byte values, then lowercase for case-insensitive search
                            text = data.decode("latin-1", errors="ignore").lower()
                            for sig in signatures:
                                if sig and sig.lower() in text:
                                    matches.append((address, sig))
                    except Exception:
                        # ignore read errors for individual regions
                        pass

                # move to next region
                address += mbi.RegionSize or 0x1000

        except Exception:
            # tolerant: do not raise, return what we found so far
            pass
        finally:
            try:
                self._close_handle(handle)
            except Exception:
                pass

        return matches

    def scan_all_processes(self, signatures, only_pids=None):
        """Scan multiple processes (psutil used for enumeration). Returns list of dicts with match details."""
        all_matches = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                if only_pids and proc.pid not in only_pids:
                    continue
                res = self.scan_process(proc.pid, signatures)
                for addr, sig in res:
                    all_matches.append({
                        "pid": proc.pid,
                        "process_name": proc.info.get("name"),
                        "address": hex(addr),
                        "signature": sig,
                    })
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        return all_matches


import discord
from discord import app_commands

import requests
import logging

from PySide6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QStackedWidget,
    QLineEdit, QTreeWidget, QTreeWidgetItem, QPushButton, QLabel, QProgressBar,
    QMessageBox, QTextEdit, QMenu, QFrame, QAbstractItemView, QDialog, QComboBox,
    QCheckBox, QSizePolicy, QSplashScreen , QGraphicsDropShadowEffect
)
from PySide6.QtWidgets import (
    QApplication, QWidget, QLabel, QPushButton, QTextEdit, QVBoxLayout,
    QHBoxLayout, QMessageBox, QProgressBar, QComboBox, QCheckBox,
    QTreeWidget, QTreeWidgetItem, QAbstractItemView, QMenu 
)
from PySide6.QtCore import Qt, QThread, Signal , QSize, QTimer, QPoint, QRect, QObject
from PySide6.QtGui import QFont , QIcon, QAction, QCursor, QColor, QPixmap

from PySide6.QtWidgets import QGraphicsOpacityEffect
from PySide6.QtGui import QPainter
from PySide6.QtCore import QPropertyAnimation, QEasingCurve


# ---------------- Enhanced Discord Logging ----------------
class DiscordLogger:
    def __init__(self):
        self.scan_start_time = None
        self.scan_stats = {
            "total_files_scanned": 0,
            "matches_found": 0,
            "removable_drives_scanned": 0,
            "suspicious_files_by_drive": defaultdict(list),
            "scan_errors": [],
        }
        self.log_queue = asyncio.Queue()
        self.last_error = None
        
    async def _send_log(self, channel_id, embed):
        """Internal method to send logs with retry and error handling"""
        try:
            if not client or not client.is_ready():
                self.last_error = "Discord client not ready"
                return False
                
            channel = client.get_channel(int(channel_id))
            if not channel:
                self.last_error = f"Channel {channel_id} not found"
                return False
                
            await channel.send(embed=embed)
            return True
        except Exception as e:
            self.last_error = str(e)
            logging.error(f"Discord log error: {e}")
            return False

    def verify_channels(self):
        """Verify that all logging channels are accessible"""
        if not client or not client.is_ready():
            return False
            
        channels_ok = True
        for name, channel_id in LOG_CHANNELS.items():
            channel = client.get_channel(int(channel_id))
            if not channel:
                logging.error(f"Cannot access {name} log channel: {channel_id}")
                channels_ok = False
                
        return channels_ok

    def format_file_info(self, file_info):
        """Formaterer fil information til Discord embed"""
        try:
            if isinstance(file_info, dict):
                info = file_info.get("info", {})
                path = file_info.get("path", "Unknown")
                category = file_info.get("category", "Unknown")
                return {
                    "name": os.path.basename(path),
                    "category": category,
                    "path": path,
                    "size": info.get("size", "Unknown"),
                    "created": info.get("created", "Unknown"),
                    "drive_type": info.get("drive_type", "Unknown"),
                    "volume": info.get("volume_name", "Unknown")
                }
            elif isinstance(file_info, (list, tuple)):
                # Handle tuples/lists from find_matches
                category = file_info[0] if len(file_info) > 0 else "Unknown"
                path = file_info[1] if len(file_info) > 1 else "Unknown"
                return {
                    "name": os.path.basename(path),
                    "category": category,
                    "path": path
                }
            else:
                # Handle unexpected types
                return {
                    "name": "Unknown",
                    "category": "Unknown",
                    "path": "Unknown"
                }
        except Exception as e:
            logging.error(f"Error formatting file info: {e}")
            return {
                "name": "Error",
                "category": "Error",
                "path": "Error formatting file info"
            }
        
    def create_scan_summary_embed(self, username):
        """Laver en detaljeret Discord embed med scan resultater"""
        duration = datetime.datetime.now() - self.scan_start_time
        
        embed = discord.Embed(
            title="🔍 Detaljeret Scan Rapport",
            color=0x9B59B6,  # Purple color
            timestamp=datetime.datetime.now()
        )
        
        # Tilføj general information
        embed.add_field(
            name="📊 Generel Information",
            value=f"👤 Bruger: {username}\n"
                  f"⏱️ Varighed: {duration.seconds} sekunder\n"
                  f"📁 Filer scannet: {self.scan_stats['total_files_scanned']}\n"
                  f"⚠️ Matches fundet: {self.scan_stats['matches_found']}\n"
                  f"💽 Eksterne drev scannet: {self.scan_stats['removable_drives_scanned']}",
            inline=False
        )
        
        # Tilføj fund per drev
        for drive, files in self.scan_stats["suspicious_files_by_drive"].items():
            if files:
                file_list = "\n".join([
                    f"- {f['name']} ({f['category']})" +
                    (f" | Oprettet: {f['created']}" if 'created' in f else "")
                    for f in files[:5]  # Vis kun top 5 for hvert drev
                ])
                if len(files) > 5:
                    file_list += f"\n...og {len(files) - 5} flere"
                    
                embed.add_field(
                    name=f"💾 Drev {drive}",
                    value=file_list,
                    inline=False
                )
                
        # Tilføj eventuelle fejl
        if self.scan_stats["scan_errors"]:
            error_list = "\n".join(self.scan_stats["scan_errors"][:5])
            if len(self.scan_stats["scan_errors"]) > 5:
                error_list += f"\n...og {len(self.scan_stats['scan_errors']) - 5} flere fejl"
            embed.add_field(
                name="⚠️ Scan Fejl",
                value=error_list,
                inline=False
            )
            
        return embed
        
    def log_scan_start(self):
        """Logger start af ny scanning"""
        self.scan_start_time = datetime.datetime.now()
        self.scan_stats = {
            "total_files_scanned": 0,
            "matches_found": 0,
            "removable_drives_scanned": 0,
            "suspicious_files_by_drive": defaultdict(list),
            "scan_errors": [],
        }
        
    def log_file_scanned(self):
        """Increment antal scannede filer"""
        self.scan_stats["total_files_scanned"] += 1
        
    def log_match_found(self, drive_letter, file_info):
        """Logger et nyt match"""
        self.scan_stats["matches_found"] += 1
        formatted_info = self.format_file_info(file_info)
        self.scan_stats["suspicious_files_by_drive"][drive_letter].append(formatted_info)
        
    def log_removable_drive(self):
        """Increment antal scannede eksterne drev"""
        self.scan_stats["removable_drives_scanned"] += 1
        
    def log_error(self, error_msg):
        """Logger en fejl under scanning"""
        self.scan_stats["scan_errors"].append(error_msg)


# ---------------- CONFIG: put your token here ----------------
DISCORD_TOKEN = "MTQzNDEwNjg1MDQxNjEzMjE3Ng.GSRVXh.W6cpQ1feFAZGWdTgXNkdxH8bLhhyyiqMO6SKBo"

# Add a dedicated webhook URL for scan results (set to your webhook)
SCAN_WEBHOOK_URL = "https://discord.com/api/webhooks/1437158269184376894/PDCugm0zz_p7qJI7OAmc43r2I063lmZxA4RfYmM2oVMHh8BuRgMt0LtZIgNj16T4-68v"  # <-- put your webhook URL here

# ---------------- Discord channel IDs (as requested) ----------------
ADMIN_LOG_KANAL_ID = "1435244193512423535"
DUMP_CHANNEL_ID = "1435244386668511303"
USER_ACTION_CHANNEL_ID = "1435244214933000224"
REPORT_CHANNEL_ID = "1435244367874097333"
ERROR_CHANNEL_ID = "1435244288035389450"
SCAN_STATUS_CHANNEL_ID = "1435244231483592764"
KOMMANDO_KANAL_ID = "1435262547459707030"
LOGIN_STORAGE_KANAL_ID = "1435262592221188188"
LOGIN_READ_KANAL_ID = "1435262576308256799"
GODKENDT_ROLLE_ID = "1434916716672192623"  # Senior Admin role ID

# ──────────────────────────────────────────────────────────────
#   DISCORD LOG DISPATCHER – med kategori-routing
# ──────────────────────────────────────────────────────────────

# <<< UDFYLD DE RIGTIGE KANAL-ID'er HER >>>
ADMIN_LOG    = "1435244193512423535"
USER_LOG_KANAL_ID     = "1435244214933000224"
SCAN_LOG_KANAL_ID     = "1435244231483592764"
RESULT_LOG_KANAL_ID   = "1435244273363845220"
ERROR_LOG_KANAL_ID    = "1435244288035389450"
DATABASE_LOG_KANAL_ID = "1435244304615473342"
SYSTEM_LOG_KANAL_ID   = "1435244319089885215"
DISCORD_LOG_KANAL_ID  = "1435244339071684641"
GUI_LOG_KANAL_ID      = "1435244352292130966"
REPORT_LOG_KANAL_ID   = "1435244367874097333"
DUMP_LOG_KANAL_ID     = "1435244386668511303"

LOG_CHANNELS = {
    "admin":    ADMIN_LOG,
    "user":     USER_LOG_KANAL_ID,
    "scan":     SCAN_LOG_KANAL_ID,
    "result":   RESULT_LOG_KANAL_ID,
    "error":    ERROR_LOG_KANAL_ID,
    "report":    REPORT_CHANNEL_ID,
    "database": DATABASE_LOG_KANAL_ID,
    "system":   SYSTEM_LOG_KANAL_ID,
    "discord":  DISCORD_LOG_KANAL_ID,
    "gui":      GUI_LOG_KANAL_ID,
    "report":   REPORT_LOG_KANAL_ID,
    "dump":     DUMP_LOG_KANAL_ID,
}

def log_to_discord(category: str, title: str, description: str, color: discord.Color = discord.Color.blurple(), user: str = None):
    """
    Enhanced version with user tracking and metadata
    
    Args:
        category: Log category for channel routing
        title: Embed title
        description: Embed description  
        color: Discord color for embed
        user: Optional username for attribution
    Returns:
        bool: True if sent successfully, False otherwise
    """
    try:
        if user is None:
            user = getattr(threading.current_thread(), "current_user", CURRENT_USER)
            
        channel_id = LOG_CHANNELS.get(category)
        if not channel_id or channel_id == "0":
            logging.warning(f"[LOG] Unknown or unset channel for category: {category}")
            return False

        # Create embed with metadata
        embed = discord.Embed(
            title=title,
            description=description,
            color=color,
            timestamp=datetime.datetime.now()
        )
        
        # Add user attribution if available
        if user and user != "unknown":
            embed.set_footer(text=f"Action performed by {user}")

        # Send async with timeout
        if client and client.is_ready():
            try:
                future = asyncio.run_coroutine_threadsafe(
                    send_safe_embed(channel_id, embed),
                    client.loop
                )
                future.result(timeout=10)  # 10 second timeout
                return True
            except (asyncio.TimeoutError, Exception) as e:
                logging.error(f"log_to_discord sending error: {e}")
                return False
        else:
            logging.info(f"(discord pending) {title} - {description}")
            return False
            
    except Exception as e:
        logging.error(f"log_to_discord error: {e}")
        return False

async def send_safe_embed(channel_id: str, embed: discord.Embed):
    """Helper for safe embed sending with channel validation"""
    channel = client.get_channel(int(channel_id))
    if not channel:
        raise ValueError(f"Invalid channel ID: {channel_id}")
    await channel.send(embed=embed)

# ---------------- CONFIG END ----------------

# ---------------- Globals ----------------
logins = {}  # username -> metadata (populated from Discord storage channel by bot)
CURRENT_USER = "unknown"
stats = {"total_logins_created": 0, "total_logins_expired": 0, "logins_per_category": defaultdict(int), "actions_per_admin": defaultdict(int)}

# ---------------- Discord client ----------------


class MyClient(discord.Client):
    def __init__(self):
        intents = discord.Intents.default()
        intents.members = True
        intents.message_content = True
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)
        self.ready_event = threading.Event()

    async def setup_hook(self):
        # nothing here; we'll sync in on_ready
        pass

    async def on_ready(self):
        logging.info(f"[discord] Ready as {self.user} (id {self.user.id})")
        await read_from_login_channel(self)
        try:
            await self.tree.sync()
        except Exception as e:
            logging.error(f"[discord] command sync error: {e}")
        self.bg_task = asyncio.create_task(check_expiring_accounts())
        self.ready_event.set()

    async def on_message(self, message):
        # Keep minimal to avoid conflicts with GUI loops
        return

client = MyClient()

def log_to_discord(
    category: str,
    title: str,
    description: str,
    color: discord.Color = discord.Color.blurple(),
    user: str = None
):
    """
    Sender log til korrekt Discord-kanal som embed.
    """
    try:
        if user is None:
            user = getattr(threading.current_thread(), "current_user", CURRENT_USER)

        channel_id = LOG_CHANNELS.get(category)
        if not channel_id or channel_id == "0":
            logging.warning(f"[LOG] Ukendt eller ugyldig kategori: {category}")
            return False

        # Opret embed
        embed = discord.Embed(
            title=title,
            description=description,
            color=color,
            timestamp=datetime.datetime.now()
        )

        if user and user != "ukendt":
            embed.set_footer(text=f"Udført af {user}")

        # Send embed til Discord
        if client and client.is_ready():
            try:
                future = asyncio.run_coroutine_threadsafe(
                    send_safe_embed(channel_id, embed),
                    client.loop
                )
                future.result(timeout=10)
                return True
            except (asyncio.TimeoutError, Exception) as e:
                logging.error(f"⚠️ log_to_discord sending error: {e}")
                return False
        else:
            logging.info(f"(discord pending) {title} - {description}")
            return False

    except Exception as e:
        logging.error(f"❌ log_to_discord error: {e}")
        return False

# ---------------- Discord helpers (metadata-only embeds) ----------------
async def create_and_send_embed(channel_id: str, title: str, description: str, color: discord.Color = discord.Color.blurple()):
    """Send a new embed created from title and description"""
    try:
        if not client or not client.is_ready():
            return
        ch = client.get_channel(int(channel_id)) 
        if not ch:
            return
        embed = discord.Embed(title=title, description=description, color=color, timestamp=datetime.datetime.now())
        await ch.send(embed=embed)
    except Exception as e:
        logging.error(f"create_and_send_embed error: {e}")

def safe_log_async(channel_id: str, title: str, description: str, color: discord.Color = discord.Color.blurple()):
    """
    Sends a metadata embed to a given channel asynchronously.
    IMPORTANT: For UI login/events we purposefully do NOT include real usernames in messages (redacted).
    """
    try:
        if client and client.is_ready():
            asyncio.run_coroutine_threadsafe(create_and_send_embed(channel_id, title, description, color), client.loop)
        else:
            logging.info(f"(discord pending) {title} - {description}")
    except Exception as e:
        logging.error(f"safe_log_async error: {e}")

async def send_to_login_channel(client_obj, username: str, hashed_password: str):
    try:
        if not client_obj or not client_obj.is_ready(): return
        ch = client_obj.get_channel(int(LOGIN_STORAGE_KANAL_ID))
        if not ch: return
        await ch.send(f"LOGIN_DATA:{username}:{hashed_password}")
    except Exception as e:
        logging.error(f"send_to_login_channel error: {e}")

def send_login_messages_async(username: str, hashed_password: str, timeout: float = 12.0) -> Tuple[bool, str]:
    """
    Send LOGIN_DATA to storage channel and replicate to read channel.
    This is done via the bot's loop using run_coroutine_threadsafe.
    """
    async def _send():
        try:
            await send_to_login_channel(client, username, hashed_password)
            read_ch = client.get_channel(int(LOGIN_READ_KANAL_ID))
            if read_ch:
                await read_ch.send(f"LOGIN_DATA:{username}:{hashed_password}")
            return True, "OK"
        except Exception as e:
            logging.error(f"send_login_messages_async error: {e}")
            return False, str(e)
    try:
        fut = asyncio.run_coroutine_threadsafe(_send(), client.loop)
        ok, info = fut.result(timeout=timeout)
        return ok, info
    except Exception as e:
        logging.error(f"send_login_messages_async run error: {e}")
        return False, str(e)

async def send_scan_embed(channel_id: str, embed: discord.Embed):
    """Send en Discord embed med scan resultater."""
    try:
        if not client or not client.is_ready(): return
        ch = client.get_channel(int(channel_id))
        if not ch: return
        await ch.send(embed=embed)
    except Exception as e:
        logging.error(f"send_scan_embed error: {e}")

def send_scan_embed_async(channel_id: str, embed: discord.Embed):
    """Send scan embed asynkront"""
    try:
        if client and client.is_ready():
            asyncio.run_coroutine_threadsafe(send_scan_embed(channel_id, embed), client.loop)
        else:
            logging.info("Discord client not ready - cannot send scan embed now.")
    except Exception as e:
        logging.error(f"send_scan_embed_async error: {e}")

async def send_ui_logs(channel_id: str, text: str, username_redacted: bool = True):
    """Sender UI logs til Discord som embed via kanal-ID."""
    try:
        if not client or not client.is_ready():
            logging.warning("Discord client not ready.")
            return

        ch = client.get_channel(int(channel_id))
        if not ch:
            logging.error(f"Kunne ikke finde kanal-ID: {channel_id}")
            return

        header = f"UI logs — {datetime.datetime.now().strftime('%H:%M:%S')}"
        max_chunk = 1900
        chunks = [text[i:i + max_chunk] for i in range(0, len(text), max_chunk)] or [""]

        for i, c in enumerate(chunks):
            title = header if i == 0 else header + " (fortsat)"
            embed = discord.Embed(
                title=title,
                description=f"```\n{c}\n```",
                color=discord.Color.purple(),
                timestamp=datetime.datetime.now()
            )
            await ch.send(embed=embed)
    except Exception as e:
        logging.error(f"send_ui_logs fejl: {e}")


        
def send_ui_logs_async(channel_id: str, text: str, username_redacted: bool = True):
    """Kører send_ui_logs() i Discord-clientens event loop."""
    try:
        if client and client.is_ready():
            asyncio.run_coroutine_threadsafe(
                send_ui_logs(channel_id, text, username_redacted),
                client.loop
            )
        else:
            logging.warning("Discord client ikke klar – sender ikke log.")
    except Exception as e:
        logging.error(f"send_ui_logs_async fejl: {e}")

async def log_admin_action(client_obj, action: str, user: str, admin: str):
        try:
            if not client_obj or not client_obj.is_ready(): return
            ch = client_obj.get_channel(int(ADMIN_LOG_KANAL_ID))
            if not ch: return
            embed = discord.Embed(title="👮 Admin Handling", description=f"**Handling:** {action}\n**Bruger:** {user}\n**Admin:** {admin}", color=discord.Color.yellow(), timestamp=datetime.datetime.now())
            await ch.send(embed=embed)
        except Exception as e:
            logging.error(f"log_admin_action error: {e}")


# ---------------- Read persisted logins from Discord read channel ----------------
async def read_from_login_channel(client_obj):
    global logins
    try:
        channel = client_obj.get_channel(int(LOGIN_READ_KANAL_ID))
        if not channel:
            logging.info("Login read channel not found.")
            return
        # Clear known logins and repopulate
        logins.clear()
        async for message in channel.history(limit=None):
            if message.author == client_obj.user and message.content.startswith("LOGIN_DATA:"):
                try:
                    _, username, hashed_pass = message.content.split(":")
                    logins[username] = {
                        "hash": hashed_pass,
                        "created": datetime.datetime.now().timestamp(),
                        "expires": (datetime.datetime.now() + datetime.timedelta(days=30)).timestamp(),
                        "created_by": str(client_obj.user.id),
                        "category": "standard",
                        "last_login": None,
                        "login_count": 0
                    }
                except Exception as e:
                    logging.error(f"Error parsing LOGIN_DATA message: {e}")
                    continue
        logging.info(f"Loaded {len(logins)} login(s) from storage channel.")
    except Exception as e:
        logging.error(f"read_from_login_channel error: {e}")
        

try:
    import del1 as user_module
except Exception:
    user_module = None

# Helper: create embed (works with discord.py if present, else a dict for debugging)
if discord is not None:
    def make_embed(title, description, footer_text):
        e = discord.Embed(title=title, description=description, color=discord.Color.green(), timestamp=datetime.datetime.utcnow())
        e.set_footer(text=footer_text)
        return e
else:
    def make_embed(title, description, footer_text):
        return {"title": title, "description": description, "footer": footer_text, "ts": datetime.datetime.utcnow().isoformat()}

# Dispatch embed via available client (tries scanner.client -> user_module.client)
async def _send_embed_async(client_obj, channel_id, embed):
    try:
        ch = client_obj.get_channel(int(channel_id))
        if ch:
            await ch.send(embed=embed)
    except Exception as e:
        print("[del1_full_with_discord] Discord send error:", e)

def dispatch_embed(scanner_instance, channel_id, embed):
    client_obj = None
    if scanner_instance is not None:
        client_obj = getattr(scanner_instance, "client", None)
    if client_obj is None and user_module is not None and hasattr(user_module, "client"):
        client_obj = getattr(user_module, "client")
    if client_obj is None or channel_id is None:
        print("[del1_full_with_discord] No discord client/channel; skipping embed send. Channel:", channel_id)
        return
    try:
        fut = asyncio.run_coroutine_threadsafe(_send_embed_async(client_obj, channel_id, embed), client_obj.loop)
        try:
            fut.result(timeout=10)
        except Exception:
            pass
    except Exception as e:
        print("[del1_full_with_discord] Failed to dispatch embed:", e)

def log_to_discord_simple(scanner_instance, channel_id, title, body):
    """
    Safe version — works even if no event loop is active.
    """
    import asyncio
    if discord is None:
        print(f"[LOG->Discord] {title}: {body}")
        return
    try:
        client_obj = getattr(scanner_instance, "client", None) if scanner_instance else None
        if client_obj is None and user_module and hasattr(user_module, "client"):
            client_obj = getattr(user_module, "client")
        if client_obj is None or not channel_id:
            print("[log_to_discord_simple] no client/channel available")
            return

        async def _send():
            ch = client_obj.get_channel(int(channel_id))
            if ch:
                await ch.send(f"**{title}**\n{body}")

        # Use running loop if present, else run directly
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(_send())
        except RuntimeError:
            asyncio.run(_send())

    except Exception as e:
        print("[log_to_discord_simple] error:", e)

SIGNATURES = {
    "Explorer.exe": [
        {"raw": "Explorer.exe", "label": "Explorer.exe", "meta": "Explorer.exe"},
        {"raw": "TZ Project / Explorer:::TZ.zip", "label": "TZ Project / Explorer", "meta": "TZ.zip"},
        {"raw": "TZ Project / Explorer:::lismoi.txt", "label": "TZ Project / Explorer", "meta": "lismoi.txt"},
        {"raw": "Hwid Reset:::hwid.exe", "label": "Hwid Reset", "meta": "hwid.exe"},
        {"raw": "Favorites Cfg:::favorites.cfg", "label": "Favorites Cfg", "meta": "favorites.cfg"},
        {"raw": "ProjectLoader:::Component.dll", "label": "ProjectLoader", "meta": "Component.dll"},
        {"raw": "Imgui.ini (Explorer):::imgui.ini", "label": "Imgui.ini (Explorer)", "meta": "imgui.ini"},
        {"raw": "Bullet Damage (Explorer):::importopti.py", "label": "Bullet Damage (Explorer)", "meta": "importopti.py"},
        {"raw": "RPF Spawn Arma (Explorer):::ZC-loadout", "label": "RPF Spawn Arma (Explorer)", "meta": "ZC-loadout"},
        {"raw": "RedEngine (Explorer):::settings.cock", "label": "RedEngine (Explorer)", "meta": "settings.cock"},
        {"raw": "Disk A:::file:///A", "label": "Disk A", "meta": "file:///A"},
        {"raw": "Disk B:::file:///B", "label": "Disk B", "meta": "file:///B"},
        {"raw": "Disk F:::file:///F", "label": "Disk F", "meta": "file:///F"},
        {"raw": "Disk G:::file:///G", "label": "Disk G", "meta": "file:///G"},
        {"raw": "Disk H:::file:///H", "label": "Disk H", "meta": "file:///H"},
        {"raw": "Disk I:::file:///I", "label": "Disk I", "meta": "file:///I"},
        {"raw": "Disk J:::file:///J", "label": "Disk J", "meta": "file:///J"},
        {"raw": "Disk K:::file:///K", "label": "Disk K", "meta": "file:///K"},
        {"raw": "Disk L:::file:///L", "label": "Disk L", "meta": "file:///L"},
        {"raw": "Disk M:::file:///M", "label": "Disk M", "meta": "file:///M"},
        {"raw": "Eulen (Explorer):::loader.cfg", "label": "Eulen (Explorer)", "meta": "loader.cfg"},
        {"raw": "Eulen (Explorer):::menyoLog.txt", "label": "Eulen (Explorer)", "meta": "menyoLog.txt"},
        {"raw": "Disk N:::file:///N", "label": "Disk N", "meta": "file:///N"},
        {"raw": "Disk Q:::file:///Q", "label": "Disk Q", "meta": "file:///Q"},
        {"raw": "Disk P:::file:///P", "label": "Disk P", "meta": "file:///P"},
        {"raw": "Disk O:::file:///O", "label": "Disk O", "meta": "file:///O"},
        {"raw": "Disk R:::file:///R", "label": "Disk R", "meta": "file:///R"},
        {"raw": "Disk S:::file:///S", "label": "Disk S", "meta": "file:///S"},
        {"raw": "Disk T:::file:///T", "label": "Disk T", "meta": "file:///T"},
        {"raw": "Disk U:::file:///U", "label": "Disk U", "meta": "file:///U"},
        {"raw": "Disk V:::file:///V", "label": "Disk V", "meta": "file:///V"},
        {"raw": "Disk W:::file:///W", "label": "Disk W", "meta": "file:///W"},
        {"raw": "Disk X:::file:///X", "label": "Disk X", "meta": "file:///X"},
        {"raw": "Disk Y:::file:///Y", "label": "Disk Y", "meta": "file:///Y"},
        {"raw": "Disk Z:::file:///Z", "label": "Disk Z", "meta": "file:///Z"},
        {"raw": "Gosth CFG (Explorer):::abc.abc", "label": "Gosth CFG (Explorer)", "meta": "abc.abc"},
        {"raw": "PsExec (Explorer):::PsExec.exe", "label": "PsExec (Explorer)", "meta": "PsExec.exe"},
        {"raw": "ProcDump (Explorer):::procdump.exe", "label": "ProcDump (Explorer)", "meta": "procdump.exe"},
        {"raw": "Susano Detected (Explorer):::cfg.latest", "label": "Susano Detected (Explorer)", "meta": "cfg.latest"},
        {"raw": "Susano Detected (Explorer):::favorites.cfg", "label": "Susano Detected (Explorer)", "meta": "favorites.cfg"},
        {"raw": "Susano Detected (Explorer):::CZltWMtLL5xBgZ2M", "label": "Susano Detected (Explorer)", "meta": "CZltWMtLL5xBgZ2M"},
        {"raw": "Sicario (Explorer):::Sicario_1.exe", "label": "Sicario (Explorer)", "meta": "Sicario_1.exe"},
        {"raw": "Susano DLL:::yachtquilleggplant.dll", "label": "Susano DLL", "meta": "yachtquilleggplant.dll"},
        {"raw": "Susano DLL:::tuliplavaoctagon.dll", "label": "Susano DLL", "meta": "tuliplavaoctagon.dll"},
        {"raw": "Tzx:::Tzx.exe", "label": "Tzx", "meta": "Tzx.exe"},
        {"raw": "D3d10 GTA5 / Explorer:::Steam\\steamapps\\common\\Grand Theft Auto V\\d3d10.dll", "label": "D3d10 GTA5 / Explorer", "meta": "d3d10.dll"},
        {"raw": "Skript Instance (Explorer):::ovisetup.dll", "label": "Skript Instance (Explorer)", "meta": "ovisetup.dll"},
        {"raw": "Skript Instance (Explorer 2):::z45bqmag", "label": "Skript Instance (Explorer 2)", "meta": "z45bqmag"},
        {"raw": "Cobra / download:::CobraLoaderv2.rar", "label": "Cobra / download", "meta": "CobraLoaderv2.rar"},
        {"raw": "Login.json / Cobra:::login.json", "label": "Login.json / Cobra", "meta": "login.json"},
        {"raw": "Disk D:::file:///D", "label": "Disk D", "meta": "file:///D"},
        {"raw": "Disk E:::file:///E", "label": "Disk E", "meta": "file:///E"},
        {"raw": "Ov Projects DLL:::ovprojects.dll", "label": "Ov Projects DLL", "meta": "ovprojects.dll"},
        {"raw": "Imdisk Detected (Explorer):::imdisk0", "label": "Imdisk Detected (Explorer)", "meta": "imdisk0"},
        {"raw": "Monesy Bypass (Explorer):::Boot.sdi", "label": "Monesy Bypass (Explorer)", "meta": "Boot.sdi"},
        {"raw": "Ez Bypass (Explorer):::FXSEXT.exe", "label": "Ez Bypass (Explorer)", "meta": "FXSEXT.exe"},
        {"raw": "Osfmount Detected (Explorer):::Osfmount", "label": "Osfmount Detected (Explorer)", "meta": "Osfmount"},
        {"raw": "Spectre Bypass (Explorer):::IMJJPUEX.EXE", "label": "Spectre Bypass (Explorer)", "meta": "IMJJPUEX.EXE"},
        {"raw": "Spectre Bypass (Explorer):::wvpci.exe", "label": "Spectre Bypass (Explorer)", "meta": "wvpci.exe"},
        {"raw": "Possivel Gosth (teste):::AMDE34B.DAT", "label": "Possivel Gosth (teste)", "meta": "AMDE34B.DAT"},
        {"raw": "Monesy Bypass:::appmgts.exe", "label": "Monesy Bypass", "meta": "appmgts.exe"},
        {"raw": "Monesy Bypass:::appmgmts.exe", "label": "Monesy Bypass", "meta": "appmgmts.exe"},
        {"raw": "Monesy Bypass:::AppCrash_appmgmts.exe", "label": "Monesy Bypass", "meta": "AppCrash_appmgmts.exe"},
        {"raw": "Bypass Stoppados (Explorer):::J:\\svchost.exe", "label": "Bypass Stoppados (Explorer)", "meta": "J:\\svchost.exe"},
        {"raw": "D3d10 / Plugins:::FiveM\\FiveM.app\\plugins\\d3d10_1.dll", "label": "D3d10 / Plugins", "meta": "d3d10_1.dll"},
        {"raw": "0x64:::FIVEM ETNERAL PROJECT YX", "label": "0x64", "meta": "FIVEM ETNERAL PROJECT YX"},
        {"raw": "Immoral Cheats Explorer:::ImmortalCheats.Co-FiveM-V2.0.2_1", "label": "Immoral Cheats Explorer", "meta": "ImmortalCheats.Co-FiveM-V2.0.2_1"},
        {"raw": "Clean pc (Explorer):::cleanpc.exe", "label": "Clean pc (Explorer)", "meta": "cleanpc.exe"},
        {"raw": "khublauncher (Explorer):::khublauncher.exe", "label": "khublauncher (Explorer)", "meta": "khublauncher.exe"},
        {"raw": "TZX (Explorer):::TZX.zip", "label": "TZX (Explorer)", "meta": "TZX.zip"},
        {"raw": "TZX (Explorer):::dxcrqb3z.zip", "label": "TZX (Explorer)", "meta": "dxcrqb3z.zip"},
        {"raw": "TZ (Explorer):::TZ.zip", "label": "TZ (Explorer)", "meta": "TZ.zip"},
        {"raw": "Lavender Premium (Explorer):::miyalaaskim.sys", "label": "Lavender Premium (Explorer)", "meta": "miyalaaskim.sys"},
        {"raw": "Susano Detected (Explorer):::favorites.cfg", "label": "Susano Detected (Explorer)", "meta": "favorites.cfg"},
        {"raw": "BleachBit (Explorer):::bleachbit.exe", "label": "BleachBit (Explorer)", "meta": "bleachbit.exe"},
        {"raw": "R-Wipe (Explorer):::RWClean.exe", "label": "R-Wipe (Explorer)", "meta": "RWClean.exe"},
        {"raw": "Imgui.ini (Explorer):::imgui.ini", "label": "Imgui.ini (Explorer)", "meta": "imgui.ini"},
        {"raw": "Privazer (Explorer):::privazer.exe", "label": "Privazer (Explorer)", "meta": "privazer.exe"},
        {"raw": "RedEngine (Explorer):::settings.cock", "label": "RedEngine (Explorer)", "meta": "settings.cock"},
        {"raw": "TdPremium (Explorer):::tdpremium.exe", "label": "TdPremium (Explorer)", "meta": "tdpremium.exe"},
        {"raw": "TdPremium 2 (Explorer):::tdloader.exe", "label": "TdPremium 2 (Explorer)", "meta": "tdloader.exe"}
    ],
    
"DPS": [
        {"raw": "test USB Oblivion:::2021/11/29:17:36:29", "label": "test USB Oblivion", "meta": "2021/11/29:17:36:29"},
        {"raw": "Tz:::905196639445192704", "label": "Tz", "meta": "905196639445192704"},
        {"raw": "vshop:::1134555236632109187", "label": "vshop", "meta": "1134555236632109187"},
        {"raw": "tz :::https://tzproject.com", "label": "tz", "meta": "https://tzproject.com"},
        {"raw": "88cheats test:::2024/03/16:13:29:49", "label": "88cheats test", "meta": "2024/03/16:13:29:49"},
        {"raw": "80% modder:::1992/06/19:22:22:17", "label": "80% modder", "meta": "1992/06/19:22:22:17"},
        {"raw": "hx loader new 27.4.24:::2024/04/15:21:03:39", "label": "hx loader new 27.4.24", "meta": "2024/04/15:21:03:39"},
        {"raw": "Skript:::2022/12/28:14:39:24", "label": "Skript", "meta": "2022/12/28:14:39:24"},
        {"raw": "OSFMountDisk ::::OSFMount", "label": "OSFMountDisk", "meta": "OSFMount"},
        {"raw": "HIDER:::visualsettings.bat", "label": "HIDER", "meta": "visualsettings.bat"},
        {"raw": "HIDER:::AI_Hider_by_GSFF.rar", "label": "HIDER", "meta": "AI_Hider_by_GSFF.rar"},
        {"raw": "HXHider:::Hx_Hider_by_GSFF.rar", "label": "HXHider", "meta": "Hx_Hider_by_GSFF.rar"},
        {"raw": "HXHider:::GFSDK_TXAA.win64.bat", "label": "HXHider", "meta": "GFSDK_TXAA.win64.bat"},
        {"raw": "Egon Kowalksi:::https://www.egon-kowalski.com", "label": "Egon Kowalksi", "meta": "https://www.egon-kowalski.com"},
        {"raw": "susano.re:::2044/10/11:13:35:05", "label": "susano.re", "meta": "2044/10/11:13:35:05"},
        {"raw": "redEngine Auth:::https://discord.com/oauth2/authorize?client_id=806056863653036063&redirect_uri=https%3A%2F%2Fredengine.eu%2Fclientarea%2Fdiscord%2Faccess-token&response_type=code&scope=identify+guilds+guilds.join", "label": "redEngine Auth", "meta": "OAuth2"},
        {"raw": "Imdisk:::2021/10/30:15:33:09", "label": "Imdisk", "meta": "2021/10/30:15:33:09"},
        {"raw": "Monster Menu:::2022/09/30:10:45:22", "label": "Monster Menu", "meta": "2022/09/30:10:45:22"},
        {"raw": "Purity:::2100/01/17:19:52:37", "label": "Purity", "meta": "2100/01/17:19:52:37"},
        {"raw": "Lsass Cleaner:::Lsass Cleaner", "label": "Lsass Cleaner", "meta": "Lsass Cleaner"},
        {"raw": "USB Oblivion:::2021/11/29:17:36:29", "label": "USB Oblivion", "meta": "2021/11/29:17:36:29"},
        {"raw": "Veracrypt Bypass:::2022/02/19:22:03:15", "label": "Veracrypt Bypass", "meta": "2022/02/19:22:03:15"},
        {"raw": "ProjectYX Free:::2022/08/07:12:40:54", "label": "ProjectYX Free", "meta": "2022/08/07:12:40:54"},
        {"raw": "Astaroth Bypass:::2022/10/14:21:34:30", "label": "Astaroth Bypass", "meta": "2022/10/14:21:34:30"},
        {"raw": "ImDisk Detected:::imdisk", "label": "ImDisk Detected", "meta": "imdisk"},
        {"raw": "Degeo:::2022/01/04:02:23:48", "label": "Degeo", "meta": "2022/01/04:02:23:48"},
        {"raw": "Bullet Damage :::2018/02/01:19:43:01", "label": "Bullet Damage", "meta": "2018/02/01:19:43:01"},
        {"raw": "Katana:::2022/10/02:17:15:03", "label": "Katana", "meta": "2022/10/02:17:15:03"},
        {"raw": "Degeo Cracked:::2022/11/12:05:40:31", "label": "Degeo Cracked", "meta": "2022/11/12:05:40:31"},
        {"raw": "Project Loader:::2022/09/10:01:10", "label": "Project Loader", "meta": "2022/09/10:01:10"},
        {"raw": "Caveira Bypass:::2022/11/26:01:53:44", "label": "Caveira Bypass", "meta": "2022/11/26:01:53:44"},
        {"raw": "Macro A-D:::2022/08/23:07:50:15", "label": "Macro A-D", "meta": "2022/08/23:07:50:15"},
        {"raw": "Cutie External:::2022/12/22:04:47:34", "label": "Cutie External", "meta": "2022/12/22:04:47:34"},
        {"raw": "Lunacy:::2022/12/08:15:58:32", "label": "Lunacy", "meta": "2022/12/08:15:58:32"},
        {"raw": "EULEN DETECT DPS:::2022/10/01:13:44:55", "label": "EULEN DETECT DPS", "meta": "2022/10/01:13:44:55"},
        {"raw": "CombatProject Detect:::2022/12/29:22:57:45", "label": "CombatProject Detect", "meta": "2022/12/29:22:57:45"},
        {"raw": "Gosth:::2022/12/27:20:32:17", "label": "Gosth", "meta": "2022/12/27:20:32:17"},
        {"raw": "Eulen FiveM Cheat:::2021/05/05:23:17:59", "label": "Eulen FiveM Cheat", "meta": "2021/05/05:23:17:59"},
        {"raw": "Anti-SS Tool:::2071/10/20:08:43:47", "label": "Anti-SS Tool", "meta": "2071/10/20:08:43:47"},
        {"raw": "Phantom String Cleaner:::2020/09/03:19:54:43", "label": "Phantom String Cleaner", "meta": "2020/09/03:19:54:43"},
        {"raw": "New ITORI:::2074/03/22:21:48:32", "label": "New ITORI", "meta": "2074/03/22:21:48:32"},
        {"raw": "Generic Autoclicker:::2021/03/03:14:04:39", "label": "Generic Autoclicker", "meta": "2021/03/03:14:04:39"},
        {"raw": "Susano.re HWID Changing tool:::2041/03/22:17:41:29", "label": "Susano.re HWID Changing tool", "meta": "2041/03/22:17:41:29"},
        {"raw": "hx 23.6.24:::2024/05/18:20:20:27", "label": "hx 23.6.24", "meta": "2024/05/18:20:20:27"},
        {"raw": "KHub Free Launcher (DPS):::2024/01/19:23:04:32", "label": "KHub Free Launcher (DPS)", "meta": "2024/01/19:23:04:32"}
    ],


    "Dnscache": [
        {"raw": "Keyauth.win (Dnscache.exe):::keyauth.win", "label": "Keyauth.win (Dnscache.exe)", "meta": "keyauth.win"},
        {"raw": "Keyauth.cc (Dnscache.exe):::keyauth.cc", "label": "Keyauth.cc (Dnscache.exe)", "meta": "keyauth.cc"},
        {"raw": "tzproject api (Dnscache.exe):::api.tzproject.com", "label": "tzproject api (Dnscache.exe)", "meta": "api.tzproject.com"},
        {"raw": "Eulen api (Dnscache.exe):::75.182.235.3.in-addr.arpa", "label": "Eulen api (Dnscache.exe)", "meta": "75.182.235.3.in-addr.arpa"},
        {"raw": "RedEngine (DnsCache):::redengine.eu", "label": "RedEngine (DnsCache)", "meta": "redengine.eu"},
        {"raw": "Gosth Injected:::api-three.pedrin.cc", "label": "Gosth Injected", "meta": "api-three.pedrin.cc"},
        {"raw": "Runner Exe werfault:::https://file.garden/ZbKdNSwt01V2UrbH/WerFault.exe", "label": "Runner Exe werfault", "meta": "https://file.garden/ZbKdNSwt01V2UrbH/WerFault.exe"},
    ],
    
        "PcaSvc": [
        {"raw": "RedEngine (PCA):::0x23df000", "label": "RedEngine (PCA)", "meta": "0x23df000"},
        {"raw": "Osf Mount:::0x587000", "label": "Osf Mount", "meta": "0x587000"},
        {"raw": "Degeo:::2022/01/04:02:23:48", "label": "Degeo", "meta": "2022/01/04:02:23:48"},
        {"raw": "ProjectLoader Em Uso:::2023/02/22:15:15:16", "label": "ProjectLoader Em Uso", "meta": "2023/02/22:15:15:16"},
        {"raw": "Gosth Injected:::0x1ada000", "label": "Gosth Injected", "meta": "0x1ada000"},
        {"raw": "Red Engine Pca:::0x25df000", "label": "Red Engine Pca", "meta": "0x25df000"},
        {"raw": "Ventiq PCA:::0x1148000", "label": "Ventiq PCA", "meta": "0x1148000"},
        {"raw": "Eternity Pca 2:::ity\\Eternity.exe", "label": "Eternity Pca 2", "meta": "ity\\Eternity.exe"},
    ],
    
        "Lsass.exe": [
        { "raw": "HX lsass.exe:::hxcheats.com", "label": "HX lsass.exe", "meta": "hxcheats.com" },
        { "raw": "HX lsass.exe:::api.hxcheats.com", "label": "HX lsass.exe", "meta": "api.hxcheats.com" },
        { "raw": "HX lsass.exe:::hxcheats.com0", "label": "HX lsass.exe", "meta": "hxcheats.com0" },
        { "raw": "TZ Project ( 1 ):::api.tzproject.com", "label": "TZ Project ( 1 )", "meta": "api.tzproject.com" },
        { "raw": "TZ Project ( 2 ):::api.tzproject.com0", "label": "TZ Project ( 2 )", "meta": "api.tzproject.com0" },
        { "raw": "TZ Project ( 2 ):::tzproject.com.com", "label": "TZ Project ( 2 )", "meta": "tzproject.com.com" },
        { "raw": "TZ Project ( 2 ):::tzproject.com0Y0", "label": "TZ Project ( 2 )", "meta": "tzproject.com0Y0" },
        { "raw": "Gosth Instance:::pedrin.cc", "label": "Gosth Instance", "meta": "pedrin.cc" },
        { "raw": "gosth lsass remove:::edrin.cc", "label": "gosth lsass remove", "meta": "edrin.cc" },
        { "raw": "keyauth (Lsass):::keyauth.win", "label": "keyauth (Lsass)", "meta": "keyauth.win" },
        { "raw": "RedEngine (Lsass):::redengine.eu", "label": "RedEngine (Lsass)", "meta": "redengine.eu" },
        { "raw": "ProjectLoader (Lsass):::projectcheats.com", "label": "ProjectLoader (Lsass)", "meta": "projectcheats.com" },
        { "raw": "CutieHook (Lsass):::shey.tech", "label": "CutieHook (Lsass)", "meta": "shey.tech" },
        { "raw": "Asgard Detected (Lsass):::api.asgardreborn.com", "label": "Asgard Detected (Lsass)", "meta": "api.asgardreborn.com" },
        { "raw": "Gosth Client (Lsass):::api-three.pedrin.cc", "label": "Gosth Client (Lsass)", "meta": "api-three.pedrin.cc" },
        { "raw": "Gosth Client (Lsass):::gosth.gg", "label": "Gosth Client (Lsass)", "meta": "gosth.gg" },
        { "raw": "Susano Detected (Lsass):::susano.re", "label": "Susano Detected (Lsass)", "meta": "susano.re" },
        { "raw": "Sicario:::ezilax.com", "label": "Sicario", "meta": "ezilax.com" },
        { "raw": "Sicario:::ezilax.com.dec", "label": "Sicario", "meta": "ezilax.com.dec" },
        { "raw": "Skript Instance ( Issas ) :::skript.gg0", "label": "Skript Instance ( Issas )", "meta": "skript.gg0" },
        { "raw": "Skript Instance ( Issas 2 ) :::skript.gg", "label": "Skript Instance ( Issas 2 )", "meta": "skript.gg" },
        { "raw": "Possible Bypass Detected:::keyauth.cc    Warning", "label": "Possible Bypass Detected", "meta": "keyauth.cc    Warning" },
        { "raw": "Possible Bypass Detected:::keyauth.win    Warning", "label": "Possible Bypass Detected", "meta": "keyauth.win    Warning" },
        { "raw": "Cutiehook Executed:::shey.tech    Severe", "label": "Cutiehook Executed", "meta": "shey.tech    Severe" },
        { "raw": "Gosth Executed:::pedrin.cc    Severe", "label": "Gosth Executed", "meta": "pedrin.cc    Severe" },
        { "raw": "Project Loader Executed:::projectcheats.com    Severe", "label": "Project Loader Executed", "meta": "projectcheats.com    Severe" },
        { "raw": "Keyauth:::keyauth.win", "label": "Keyauth", "meta": "keyauth.win" },
        { "raw": "Keyauth:::keyauth.win", "label": "Keyauth", "meta": "keyauth.win" },
        { "raw": "Keyauth:::keyauth.win-2wh", "label": "Keyauth", "meta": "keyauth.win-2wh" },
        { "raw": "Skript:::skript.gg", "label": "Skript", "meta": "skript.gg" },
        { "raw": "Runner I (Lsass.exe):::api.learnenglish.store", "label": "Runner I (Lsass.exe)", "meta": "api.learnenglish.store" },
        { "raw": "Runner II (Lsass.exe):::api.tryhardnelfen.shop", "label": "Runner II (Lsass.exe)", "meta": "api.tryhardnelfen.shop" },
        { "raw": "Runner III (Lsass.exe):::fivemmumble.site", "label": "Runner III (Lsass.exe)", "meta": "fivemmumble.site" },
        { "raw": "Lavender I (Lsass.exe):::lavenderpremium.com", "label": "Lavender I (Lsass.exe)", "meta": "lavenderpremium.com" },
        { "raw": "Dego Cheat I (Lsass.exe):::api.degeoacademy.xyz", "label": "Dego Cheat I (Lsass.exe)", "meta": "api.degeoacademy.xyz" },
        { "raw": "SkyAuth I (Lsass.exe):::skyproject.cc", "label": "SkyAuth I (Lsass.exe)", "meta": "skyproject.cc" },
        { "raw": "imber I (Lsass.exe):::api.imber.dev", "label": "imber I (Lsass.exe)", "meta": "api.imber.dev" },
        { "raw": "AntiEcho Bypass I (Lsass.exe):::antiEcho.xyz", "label": "AntiEcho Bypass I (Lsass.exe)", "meta": "antiEcho.xyz" },
    ],
        
        "Task Scheduler": [
        {
            "raw": "CMD Scheduled:::<command>C:\\windows\\system32\\cmd.exe</command>",
            "label": "CMD Scheduled",
            "meta": "C:\\windows\\system32\\cmd.exe"
        },
        {
            "raw": "Powershell Scheduled:::<command>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</command>",
            "label": "Powershell Scheduled",
            "meta": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        },
        ],

    "Diagtrack": [
        {
            "raw": "Regedit opened in boot:::regedit.exe",
            "label": "Regedit opened in boot",
            "meta": "regedit.exe"
        },
        {
            "raw": "System Informer opened in boot:::SystemInformer.exe",
            "label": "System Informer opened in boot",
            "meta": "SystemInformer.exe"
        },
        {
            "raw": "Visual Studio opened in boot:::vc.exe",
            "label": "Visual Studio opened in boot",
            "meta": "vc.exe"
        },
        {
            "raw": "NodeJs interacted with in boot:::node.exe",
            "label": "NodeJs interacted with in boot",
            "meta": "node.exe"
        },
        {
            "raw": "Python interacted with in Boot:::py.exe",
            "label": "Python interacted with in Boot",
            "meta": "py.exe"
        }
    ],

    "WindowsTemp_Files": [
        {"raw": ".exe", "label": "Executable in Temp", "meta": "Suspicious exe in temp"},
        {"raw": ".dll", "label": "DLL in Temp", "meta": "Suspicious dll in temp"},
        {"raw": ".bat", "label": "Batch in Temp", "meta": "Suspicious batch in temp"},
        {"raw": ".ps1", "label": "PowerShell in Temp", "meta": "Suspicious PowerShell in temp"},
        {"raw": ".vbs", "label": "VBScript in Temp", "meta": "Suspicious VBScript in temp"},
        {"raw": ".tmp", "label": "Suspicious Temp File", "meta": "Unusual temp file"},
        {"raw": "~$", "label": "Hidden File", "meta": "Hidden temp file"}
    ]
}


# ---------------- Utilities ----------------
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def send_scan_results_webhook(webhook_url: str, matches, title: str = "Scan Results", username: str = "Scanner Bot") -> bool:
    """Send scan results to a Discord webhook (summary + paginated embeds)."""
    try:
        import requests
    except Exception:
        logging.error("requests not available; cannot send webhook")
        return False

    if not webhook_url:
        logging.warning("No webhook URL provided")
        return False

    try:
        embeds = []

        # Summary embed
        summary = {
            "title": title,
            "color": 0x9B59B6,
            "fields": [
                {"name": "Total Matches", "value": str(len(matches)), "inline": True},
                {"name": "Scan Time", "value": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"), "inline": True},
            ],
            "timestamp": datetime.datetime.utcnow().isoformat()
        }
        embeds.append(summary)

        # Detailed results (group fields to avoid embed limits)
        current_embed = {"title": "Found Items", "color": 0x9B59B6, "fields": []}
        for i, match in enumerate(matches, 1):
            proc = match.get("process_name", "Unknown")
            addr = match.get("address", "Unknown")
            sig = match.get("signature", "Unknown")
            value = f"Process: {proc}\nLocation: {addr}\nSignature: {sig}"
            # keep field value reasonably sized
            if len(value) > 1000:
                value = value[:997] + "..."
            current_embed["fields"].append({"name": f"Match {i}", "value": value, "inline": False})

            # Flush when near Discord limits (use 20 to be safe)
            if len(current_embed["fields"]) >= 20:
                embeds.append(current_embed)
                current_embed = {"title": "Found Items (cont.)", "color": 0x9B59B6, "fields": []}

        if current_embed["fields"]:
            embeds.append(current_embed)

        payload = {"username": username, "embeds": embeds}
        resp = requests.post(webhook_url, json=payload, timeout=10)
        return resp.status_code in (200, 204)
    except Exception as e:
        logging.error(f"send_scan_results_webhook error: {e}")
        return False

def get_system_paths():
    """Henter sti til vigtige system mapper"""
    paths = {
        "DPS": r"C:\Windows\System32\dps",
        "DNSCache": r"C:\Windows\System32\dnsrslvr",
        "PcaSvc": r"C:\Windows\System32\pcasvc",
        "TaskScheduler": r"C:\Windows\System32\Tasks",
        "Diagtrack": r"C:\Windows\System32\diagtrack",
        "WindowsTemp": os.environ.get("TEMP", r"C:\Windows\Temp")
    }
    return {k: v for k, v in paths.items() if os.path.exists(v)}

def get_drive_type(drive):
    """Identificerer drev type og detaljer."""
    try:
        import win32api
        import win32file
        drive_type = win32file.GetDriveType(drive)
        drive_info = {
            "path": drive,
            "type": "unknown",
            "is_removable": False
        }
        
        # Get volume information
        try:
            vol_name, vol_serial, max_component, flags, fs_name = win32api.GetVolumeInformation(drive)
            drive_info["volume_name"] = vol_name
            drive_info["filesystem"] = fs_name
        except:
            drive_info["volume_name"] = ""
            drive_info["filesystem"] = ""
        
        # Identificer drev type
        if drive_type == win32file.DRIVE_REMOVABLE:  # USB/Memory Card
            drive_info["type"] = "removable"
            drive_info["is_removable"] = True
        elif drive_type == win32file.DRIVE_FIXED:    # Hard Drive
            drive_info["type"] = "fixed"
        elif drive_type == win32file.DRIVE_REMOTE:   # Network Drive
            drive_info["type"] = "network"
        elif drive_type == win32file.DRIVE_CDROM:    # CD/DVD
            drive_info["type"] = "cdrom"
            drive_info["is_removable"] = True
        elif drive_type == win32file.DRIVE_RAMDISK:  # RAM Disk
            drive_info["type"] = "ramdisk"
        
        return drive_info
    except:
        return {"path": drive, "type": "unknown", "is_removable": False}

def get_system_paths():
    """Henter sti til vigtige system mapper"""
    paths = {
        "DPS": r"C:\Windows\System32\dps",
        "DNSCache": r"C:\Windows\System32\dnsrslvr",
        "PcaSvc": r"C:\Windows\System32\pcasvc",
        "TaskScheduler": r"C:\Windows\System32\Tasks",
        "Diagtrack": r"C:\Windows\System32\diagtrack",
        "WindowsTemp": os.environ.get("TEMP", r"C:\Windows\Temp")
    }
    return {k: v for k, v in paths.items() if os.path.exists(v)}

def get_all_drives():
    """Henter alle tilgængelige drev med ekstra fokus på eksterne drev."""
    drives = []
    for d in string.ascii_uppercase:
        drive_path = f"{d}:\\"
        if os.path.exists(drive_path):
            drive_info = get_drive_type(drive_path)
            drives.append(drive_info)
    return drives

def size_to_hex(path):
    try: return hex(os.path.getsize(path))
    except: return "unknown"

def create_backup():
    backup_data = {"logins": logins, "stats": stats, "timestamp": datetime.datetime.now().isoformat()}
    backup_file = f"backup_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(backup_file, "w", encoding="utf-8") as f:
        json.dump(backup_data, f, indent=4)
    # send metadata to admin log channel (no file upload by design per your request)
    log_to_discord("admin", "📦 Daglig backup oprettet", f"Backup created: {backup_file}")
    return backup_file

async def check_expiring_accounts():
    """Check for soon-to-expire accounts and send notifications."""
    while True:
        try:
            now = datetime.datetime.now()
            for username, data in list(logins.items()):
                expires = datetime.datetime.fromtimestamp(data["expires"])
                days_left = (expires - now).days
                if days_left in [7,3,1] and not data.get("notified_" + str(days_left)):
                    channel = client.get_channel(int(KOMMANDO_KANAL_ID))
                    if channel:
                        embed = discord.Embed(
                            title="⚠️ Login Udløber Snart",
                            description=f"**Bruger:** {username}\n**Udløber om:** {days_left} dage\n**Kategori:** {data['category']}",
                            color=discord.Color.orange()
                        )
                        await channel.send(embed=embed)
                        data["notified_" + str(days_left)] = True
            
            # Daily backup at midnight
            if now.hour == 0 and now.minute == 0:
                backup_file = create_backup()
                channel = client.get_channel(int(ADMIN_LOG_KANAL_ID))
                if channel:
                    await channel.send(f"📦 Daglig backup oprettet: {backup_file}")
            
            await asyncio.sleep(3600)  # Check every hour
            
        except Exception as e:
            logging.error(f"check_expiring_accounts loop error: {e}")
            await asyncio.sleep(60)  # Wait a minute on error before retrying

# ---------------- Signals ----------------
class SignalHandler(QObject):
    # Signals must be defined on a QObject subclass so they can be connected/emitted.
    result = Signal(str, str, str)
    status = Signal(str)
    log = Signal(str)
    finished = Signal()
    progress = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        # no extra state needed; signals are class attributes
        # ---------------- UI constants / helpers ----------------
BASE_FONT = QFont("Segoe UI", 10)

def sidebar_button(text, object_name="sidebarBtn"):
    btn = QPushButton(text)
    btn.setObjectName(object_name)
    btn.setCursor(Qt.PointingHandCursor)
    btn.setMinimumHeight(42)
    btn.setStyleSheet("text-align:left; padding-left:12px;")
    return btn

# ---------------- Login Page ----------------
class LoginPage(QWidget):
    login_success = Signal()

    def __init__(self):
        super().__init__()
        self.setStyleSheet(self.login_qss())
        self.setFont(QFont("Consolas", 10))

        root = QVBoxLayout(self)
        root.setContentsMargins(40, 40, 40, 40)
        root.setSpacing(18)
        root.setAlignment(Qt.AlignCenter)

        # --- Login Card ---
        card = QFrame()
        card.setObjectName("loginCard")
        card_layout = QVBoxLayout(card)
        card_layout.setSpacing(14)
        card_layout.setContentsMargins(36, 36, 36, 36)

        # Shadow
        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(40)
        shadow.setXOffset(0)
        shadow.setYOffset(8)
        shadow.setColor(QColor(0, 255, 0, 60))
        card.setGraphicsEffect(shadow)

        # Title
        title = QLabel("Cheater Exposed Scanner — Login")
        title.setFont(QFont("Consolas", 20, QFont.Weight.Bold))
        title.setAlignment(Qt.AlignCenter)
        subtitle = QLabel("Access restricted. Authorized users only.")
        subtitle.setAlignment(Qt.AlignCenter)
        subtitle.setStyleSheet("color: #66ff66; font-size: 13px;")

        # Inputs
        self.username = QLineEdit()
        self.username.setPlaceholderText("Username")
        self.username.setObjectName("username")

        self.password = QLineEdit()
        self.password.setPlaceholderText("Password")
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setObjectName("password")

        # Button
        self.btn_login = QPushButton("ENTER SYSTEM")
        self.btn_login.setObjectName("primary")
        self.btn_login.setFixedHeight(38)

        # Log area
        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setFixedHeight(130)
        self.log_area.setPlaceholderText("System activity log (redacted)...")

        # Layout
        card_layout.addWidget(title)
        card_layout.addWidget(subtitle)
        card_layout.addSpacing(15)
        card_layout.addWidget(self.username)
        card_layout.addWidget(self.password)
        card_layout.addSpacing(10)
        card_layout.addWidget(self.btn_login)
        card_layout.addSpacing(15)
        card_layout.addWidget(self.log_area)

        root.addStretch()
        root.addWidget(card)
        root.addStretch()

        self.btn_login.clicked.connect(self.try_login)

    def login_qss(self):
        return """
        QWidget {
            background-color: #000000;
            color: #00FF00;
            font-family: Consolas, 'Courier New', monospace;
        }
        QFrame#loginCard {
            background: #0a0a0a;
            border-radius: 16px;
            border: 1px solid #00FF00;
        }
        QLabel {
            color: #00FF00;
        }
        QLineEdit {
            background: #111;
            border: 1px solid #00FF00;
            border-radius: 8px;
            padding: 8px 12px;
            color: #00FF00;
            selection-background-color: #009900;
            selection-color: black;
        }
        QLineEdit:focus {
            border: 1px solid #33FF33;
            box-shadow: 0 0 6px #33FF33;
        }
        QPushButton#primary {
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                        stop:0 #00aa00, stop:1 #007700);
            color: #fff;
            border: none;
            border-radius: 10px;
            font-weight: 700;
            font-size: 14px;
            letter-spacing: 1px;
        }
        QPushButton#primary:hover {
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                        stop:0 #00ff00, stop:1 #00aa00);
            color: black;
        }
        QTextEdit {
            background: #050505;
            border: 1px solid #003300;
            border-radius: 10px;
            color: #00FF00;
            font-size: 12px;
            padding: 8px;
        }
        """

    def try_login(self):
        global logins, CURRENT_USER
        username = self.username.text().strip()
        password = self.password.text().strip()
        if not username or not password:
            QMessageBox.warning(self, "Manglende data", "Indtast både brugernavn og password.")
            return
        hashed = hash_password(password)
        if username in logins and logins[username]["hash"] == hashed:
            now = datetime.datetime.now().timestamp()
            if logins[username]["expires"] < now:
                self.log("Login rejected: expired credential (redacted).")
                QMessageBox.warning(self, "Fejl", "This login has expired. Contact an administrator.")
                return
            logins[username]["last_login"] = now
            logins[username]["login_count"] = logins[username].get("login_count", 0) + 1
            CURRENT_USER = username
            log_to_discord("user", "🔐 Login", f"Bruger **{username}** loggede ind.")
            # send metadata to discord WITHOUT username (per request)
            log_to_discord("gui", "🔐 Login", f"Bruger **{username}** Åbned gui.")
            QMessageBox.information(self, "Login", "Login approved.")
            self.login_success.emit()
        else:
            self.log("Login rejected: invalid credential (redacted).")
            QMessageBox.warning(self, "Fejl", "Invalid username or password.")

# ---------------- Classic scanner page ----------------
class ScannerPage(QWidget):
    def __init__(self):
        super().__init__()
        self.setFont(BASE_FONT)
        self.current_user = CURRENT_USER
        self.init_ui()
        
    def qss(self): return """
    
    QWidget {
        background: transparent;
        color: #00FF00;
        font-family: Consolas, 'Courier New', monospace;
    }

    /* Input fields */
    QLineEdit {
        background: #0a0a0a;
        border: 1px solid #00FF00;
        padding: 8px;
        border-radius: 8px;
        color: #00FF00;
        selection-background-color: #009900;
        selection-color: black;
    }
    QLineEdit:focus {
        border: 1px solid #33FF33;
        box-shadow: 0 0 8px #00FF00;
    }

    /* Buttons */
    QPushButton {
        background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 #00aa00, stop:1 #007700);
        color: white;
        border-radius: 6px;
        padding: 6px;
        min-height: 30px;
        font-weight: bold;
    }
    QPushButton:hover {
               background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 #00ff00, stop:1 #00aa00);
        color: black;
    }
    QPushButton:disabled {
        background: #003300;
        color: #006600;
    }

    /* Tree widget */
    QTreeWidget {
        background: #0d0d0d;
        border: 1px solid #003300;
        border-radius: 8px;
        color: #00FF00;
        font-size: 13px;
    }
    QTreeWidget::item:selected {
        background-color: rgba(0,255,0,0.2);
        color: #b6ffb6;
    }
    QTreeWidget::item:hover {
        background-color: rgba(0,255,0,0.1);
    }

    /* Text edit areas */
    QTextEdit {
        background: #0d0d0d;
        border: 1px solid #003300;
        border-radius: 8px;
        color: #00FF00;
        padding: 8px;
        font-size: 13px;
    }

    /* Progress bar */
    QProgressBar {
        border: 1px solid #00FF00;
        border-radius: 6px;
        text-align: center;
        background: #0a0a0a;
        color: #00FF00;
    }
    QProgressBar::chunk {
        background-color: #00FF00;
        border-radius: 6px;
        box-shadow: 0 0 6px #00FF00;
    }
    """


    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12,12,12,12)
        # top controls
        top = QHBoxLayout()
        self.search_input = QLineEdit(); self.search_input.setPlaceholderText("File name/exe or registry key")
        self.interval_combo = QComboBox(); self.interval_combo.addItems(["60","120","300","600"]); self.interval_combo.setCurrentText("60")
        self.auto_dump_cb = QCheckBox("Auto-dump on match")
        self.btn_start = QPushButton("Search (Continuous)"); self.btn_stop = QPushButton("Stop"); self.btn_stop.setEnabled(False)
        self.btn_dump = QPushButton("Dump explorer"); self.btn_export = QPushButton("Export report")
        self.btn_delete_selected = QPushButton("Delete selected"); self.btn_upload_logs = QPushButton("Upload logs")
        top.addWidget(self.search_input); top.addWidget(QLabel("Interval(s):")); top.addWidget(self.interval_combo); top.addWidget(self.auto_dump_cb)
        top.addWidget(self.btn_start); top.addWidget(self.btn_stop); top.addWidget(self.btn_dump); top.addWidget(self.btn_export); top.addWidget(self.btn_delete_selected); top.addWidget(self.btn_upload_logs)
        layout.addLayout(top)

        # tree area
        self.results_tree = QTreeWidget(); self.results_tree.setHeaderLabels(["Found items"]); self.results_tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        layout.addWidget(self.results_tree, 1)

        # status & progress
        status_layout = QHBoxLayout()
        self.progress = QProgressBar(); self.progress.setVisible(False)
        self.lbl_status = QLabel("Ready")
        status_layout.addWidget(self.progress, 1); status_layout.addWidget(self.lbl_status, 0)
        layout.addLayout(status_layout)

        # log area
        self.log = QTextEdit(); self.log.setReadOnly(True); self.log.setFixedHeight(160)
        layout.addWidget(self.log)

        # signals
        self.signals = SignalHandler()
        self.signals.result.connect(self.on_result)
        self.signals.status.connect(self.on_status)
        self.signals.log.connect(self.on_log)
        self.signals.finished.connect(self.on_finished)

        self.stop_event = threading.Event()
        self.duplicates = defaultdict(lambda: defaultdict(list))
        self.auto_dumped_pids = set()

        # connect
        self.btn_start.clicked.connect(self.on_start_clicked)
        self.btn_stop.clicked.connect(self.on_stop_clicked)
        self.btn_dump.clicked.connect(self.on_dump_clicked)
        self.btn_export.clicked.connect(self.on_export_clicked)
        self.btn_delete_selected.clicked.connect(self.on_delete_selected)
        self.btn_upload_logs.clicked.connect(self.on_upload_logs_clicked)
        self.search_input.returnPressed.connect(self.on_start_clicked)
        self.results_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.results_tree.customContextMenuRequested.connect(self.on_context_menu)

    # UI handlers
    def on_result(self, type_, parent, info):
        color_map = {"FILE": Qt.cyan, "REG": Qt.green, "MOUNTED": Qt.yellow, "STARTED": Qt.magenta, "MEM": Qt.red}
        color = color_map.get(type_, Qt.white)
        items = self.results_tree.findItems(parent, Qt.MatchExactly|Qt.MatchRecursive,0)
        if items:
            parent_item = items[0]
        else:
            parent_item = QTreeWidgetItem([parent])
            self.results_tree.addTopLevelItem(parent_item)
        child = QTreeWidgetItem([info])
        child.setForeground(0, color)
        path_to_store = None
        if isinstance(info, str) and os.path.isabs(info):
            path_to_store = info
        child.setData(0, Qt.UserRole, path_to_store)
        parent_item.addChild(child)
        parent_item.setExpanded(True)
        self.results_tree.setCurrentItem(child)

    def on_status(self,text): self.lbl_status.setText(text)
    def on_log(self,text):
        self.log.append(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {text}")
        logging.info(text)

    def on_finished(self):
        self.progress.setVisible(False)
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.on_status(f"Continuous scan stopped — found {self.results_tree.topLevelItemCount()} elementer")
        self.on_log("Continuous scan stopped")
        log_to_discord("scan", "⏹️ Scan stopped", "A user stopped scanning (username redacted).")

    def on_start_clicked(self):
        query = self.search_input.text().strip()
        if not query:
            QMessageBox.information(self, "Info", "Indtast et søgeord først.")
            return
        self.results_tree.clear(); self.log.clear(); self.duplicates.clear()
        self.stop_event.clear()
        self.btn_start.setEnabled(False); self.btn_stop.setEnabled(True)
        self.progress.setVisible(True); self.progress.setRange(0,0)
        try:
            interval = int(self.interval_combo.currentText())
        except Exception:
            interval = 60
        self.on_status(f"Starting continuous full-PC scan for '{query}' (interval {interval}s)")
        self.on_log(f"Continuous scan started for: {query} (interval {interval}s) auto-dump={'on' if self.auto_dump_cb.isChecked() else 'off'}")
        self.on_log(f"Scan started by {self.current_user} - Query: {query}")
        log_to_discord("scan", "▶️ Scan started", 
                      f"Query: {query}\nInterval: {interval}s\nAuto-dump: {self.auto_dump_cb.isChecked()}",
                      user=self.current_user)
        t = threading.Thread(target=self.full_scan_loop, args=(query, interval), daemon=True)
        t.start()

    def on_stop_clicked(self):
        self.stop_event.set()
        self.on_status("Stop requested")
        self.on_log("Stop requested")
        log_to_discord("scan", "⏸️ Stop requested", "A user requested stop (username redacted).")

    def on_dump_clicked(self):
        pid = None
        for proc in psutil.process_iter(['pid','name']):
            try:
                if proc.info.get('name','').lower()=='explorer.exe':
                    pid = proc.info.get('pid')
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not pid:
            QMessageBox.information(self, "Dump", "Kunne ikke finde explorer.exe process.")
            self.on_log("Dump aborted: explorer.exe not found")
            log_to_discord("dump","💥 Dump aborted", "Auto dump aborted: explorer.exe not found (redacted).")
            return
        try:
            outfile = Path.cwd()/f"explorer_{pid}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.dmp"
            self.on_log(f"Attempting to create dump for PID {pid} -> {outfile}")
            self.create_process_dump(pid, str(outfile))
            QMessageBox.information(self, "Dump", f"Dump created: {outfile}")
            self.on_log(f"Dump created: {outfile}")
            log_to_discord("dump","💾 Dump created", 
                      f"Dump file: {outfile.name}",
                      user=self.current_user)
        except Exception as e:
            QMessageBox.warning(self, "Dump error", f"Could not create dump: {e}")
            self.on_log(f"Dump error: {e}")
            log_to_discord("error","⚠️ Dump error", f"Dump failed (redacted): {e}")

    def on_export_clicked(self):
        if self.results_tree.topLevelItemCount()==0: return
        now = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out = Path.cwd()/f"AnyViewer_report_{now}.txt"
        with open(out,"w",encoding="utf-8") as f:
            def recurse(item,prefix=""):
                f.write(prefix+item.text(0)+"\n")
                for i in range(item.childCount()):
                    recurse(item.child(i),prefix+"  ")
            for i in range(self.results_tree.topLevelItemCount()):
                recurse(self.results_tree.topLevelItem(i))
        QMessageBox.information(self,"Rapport",f"Rapport saved: {out}")
        self.on_log(f"Rapport saved: {out}")
        log_to_discord("report","📤 Report exported", f"A report was exported: {out.name} (redacted).")

    def on_delete_selected(self):
        selected=self.results_tree.selectedItems()
        if not selected: return
        files=[]
        for i in selected:
            path = i.data(0, Qt.UserRole)
            if path and os.path.exists(path):
                files.append(path)
        if not files:
            QMessageBox.information(self,"Delete","Ingen eksisterende filer valgt.")
            return
        reply=QMessageBox.question(self,"Confirm",f"Delete {len(files)} files?",QMessageBox.Yes|QMessageBox.No)
        if reply!=QMessageBox.Yes: return
        for f in files:
            try: os.remove(f)
            except Exception as e: self.on_log(f"Sletningsfejl: {e}")
        for i in selected:
            parent=i.parent()
            if parent: parent.removeChild(i)
            else: self.results_tree.takeTopLevelItem(self.results_tree.indexOfTopLevelItem(i))
        self.on_log(f"Deleted {len(files)} files")
        log_to_discord("action", "🗑️ Files deleted", 
                      f"{len(files)} files deleted by user",
                      user=self.current_user)

    def on_upload_logs_clicked(self):
        text = self.log.toPlainText() or "(no UI logs)"
        self.on_log("User requested log upload (UI logs)")
        send_ui_logs_async(REPORT_CHANNEL_ID, text, True)
        QMessageBox.information(self, "Upload logs", "UI logs sent to Discord (no local file created).")

    def on_context_menu(self,pos):
        item=self.results_tree.itemAt(pos)
        if not item: return
        path = item.data(0, Qt.UserRole)
        menu=QMenu(self)
        if path and os.path.exists(path):
            menu.addAction("Open file", lambda:self.open_file(path))
            menu.addAction("Open folder", lambda:self.open_folder(path))
            menu.addAction("Copy path", lambda:self.copy_path(path))
        else:
            menu.addAction("Copy text", lambda: QApplication.clipboard().setText(item.text(0)))
        menu.exec(self.results_tree.viewport().mapToGlobal(pos))

    def open_file(self,txt):
        try:
            subprocess.Popen(['explorer', txt], shell=False)
        except Exception as e:
            self.on_log(f"Open file error: {e}")

    def open_folder(self,txt):
        try:
            folder = txt if os.path.isdir(txt) else os.path.dirname(txt)
            if not folder:
                self.on_log("No folder to open")
                return
            subprocess.Popen(['explorer', folder], shell=False)
        except Exception as e:
            self.on_log(f"Open folder error: {e}")

    def copy_path(self,txt): QApplication.clipboard().setText(txt)

    # scanning logic
    def scan_drive(self,drive,query):
        for root,dirs,files in os.walk(drive,topdown=True):
            if self.stop_event.is_set(): return
            dirs[:] = [d for d in dirs if os.access(os.path.join(root,d),os.R_OK)]
            for f in files:
                if self.stop_event.is_set(): return
                if query.lower() in f.lower():
                    full=os.path.join(root,f)
                    try:
                        size_hex=size_to_hex(full)
                    except Exception:
                        size_hex="unknown"
                    self.duplicates[f][size_hex].append(full)
                    self.signals.result.emit("FILE", f"{f} ({size_hex})", full)
                    log_to_discord("result", "✅ Match fundet", f"Fil: `{f}`")
            self.signals.status.emit(f"Searching in {drive} — {root}")

    def scan_registry(self,root,subkey,query,depth=0):
        """Scan registry keys recursively for matches"""
        if self.stop_event.is_set() or depth > 20: 
            return
            
        root_names = {
            winreg.HKEY_LOCAL_MACHINE: "HKEY_LOCAL_MACHINE",
            winreg.HKEY_CURRENT_USER: "HKEY_CURRENT_USER"
        }
        
        try:
            with winreg.OpenKey(root, subkey) as key:
                i = 0
                while True:
                    if self.stop_event.is_set():
                        return
                    try:
                        name = winreg.EnumKey(key, i)
                        path = f"{root_names[root]}\\{subkey}\\{name}".strip("\\")
                        
                        # Check for matches
                        if query and query.lower() in name.lower():
                            self.signals.result.emit("REG", path, "Registry Key")
                            log_to_discord("result", "🔎 Registry match", f"Registry key matched: {name} (path redacted)")
                            
                        # Recursive scan
                        new_subkey = f"{subkey}\\{name}" if subkey else name
                        self.scan_registry(root, new_subkey, query, depth+1)
                        i += 1
                    except OSError:
                        break
        except Exception as e:
            logging.error(f"scan_registry error: {e}")

    def scan_mounted_devices(self,query):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\MountedDevices") as key:
                i=0
                while True:
                    if self.stop_event.is_set(): return
                    try:
                        name=winreg.EnumValue(key,i)[0]
                        if query.lower() in name.lower():
                            self.signals.result.emit("MOUNTED",name,"Mounted Device")
                            log_to_discord("result", "📌 Mounted device match {metadata}", "Mounted device matched (redacted).")
                        i+=1
                    except OSError: break
        except Exception as e:
            logging.error(f"scan_mounted_devices error: {e}")

    def full_scan_loop(self, query, interval):
        while not self.stop_event.is_set():
            try:
                self.signals.log.emit(f"🔍 Starting full scan for: {query}")
                drives = get_all_drives()
                drive_queue = queue.Queue()
                for d in drives: drive_queue.put(d)
                drive_threads = []
                def drive_worker():
                    while not drive_queue.empty() and not self.stop_event.is_set():
                        try:
                            d = drive_queue.get_nowait()
                        except queue.Empty:
                            return
                        try:
                            self.scan_drive(d, query)
                        except Exception as e:
                            self.signals.log.emit(f"Drive scan error {d}: {e}")
                        finally:
                            drive_queue.task_done()
                for _ in range(min(8, max(1, len(drives)))):
                    t = threading.Thread(target=drive_worker, daemon=True)
                    t.start()
                    drive_threads.append(t)

                reg_threads = []
                for root in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
                    t = threading.Thread(target=self.scan_registry, args=(root, "", query), daemon=True)
                    t.start()
                    reg_threads.append(t)

                t_mount = threading.Thread(target=self.scan_mounted_devices, args=(query,), daemon=True)
                t_mount.start()

                t_ex = threading.Thread(target=self.inspect_explorer_processes, args=(query,), daemon=True)
                t_ex.start()

                for t in drive_threads:
                    t.join()

                for t in reg_threads:
                    t.join(timeout=5)
                t_mount.join(timeout=5)
                t_ex.join(timeout=5)

                self.signals.status.emit(f"Scan cycle complete. Waiting {interval//60} min...")
                for _ in range(interval):
                    if self.stop_event.is_set():
                        break
                    time.sleep(1)

            except Exception as e:
                self.signals.log.emit(f"Error in full_scan_loop: {e}")
                logging.error(f"full_scan_loop error: {e}")
                log_to_discord("error", "⚠️ Scan error", "An error occurred during scan (redacted).")
                time.sleep(5)
        self.signals.finished.emit()

    def inspect_explorer_processes(self, query):
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'username']):
            if self.stop_event.is_set():
                return
            try:
                if not proc.info or proc.info.get('name', '').lower() != 'explorer.exe':
                    continue
                pid = proc.info.get('pid')
                exe = proc.info.get('exe') or "<ukendt exe>"
                user = proc.info.get('username') or "<ukendt bruger>"
                try:
                    meminfo = proc.memory_info()
                    mem_summary = f"PID:{pid} | USER:{user} | RSS:{getattr(meminfo,'rss',0)} | VMS:{getattr(meminfo,'vms',0)}"
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    mem_summary = f"PID:{pid} | USER:{user} | (memory info: adgang nægtet)"
                parent_label = f"explorer.exe (PID {pid})"
                self.signals.result.emit("STARTED", parent_label, mem_summary)
                try:
                    maps = proc.memory_maps()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    maps = []
                found_match = False
                for m in maps:
                    if self.stop_event.is_set(): return
                    path = getattr(m, 'path', None) or (m[0] if isinstance(m, (list,tuple)) and m else None)
                    if not path:
                        continue
                    try:
                        if query.lower() in os.path.basename(path).lower() or query.lower() in path.lower():
                            info = f"Mapped file: {os.path.basename(path)} (no path shared)"
                            self.signals.result.emit("MEM", parent_label, info)
                            self.signals.log.emit(f"Found mapped file matching '{query}': {os.path.basename(path)}")
                            found_match = True
                    except Exception:
                        continue
                try:
                    ofiles = proc.open_files()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    ofiles = []
                for of in ofiles:
                    if self.stop_event.is_set(): return
                    fpath = getattr(of, 'path', None) or (of[0] if isinstance(of,(list,tuple)) and of else None)
                    if not fpath:
                        continue
                    try:
                        if query.lower() in os.path.basename(fpath).lower() or query.lower() in fpath.lower():
                            info = f"Open file: {os.path.basename(fpath)}"
                            self.signals.result.emit("FILE", parent_label, fpath)
                            self.signals.log.emit(f"Found open file matching '{query}': {os.path.basename(fpath)}")
                            found_match = True
                    except Exception:
                        continue
                try:
                    conns = proc.connections()
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    conns = []
                for c in conns:
                    if self.stop_event.is_set(): return
                    laddr = f"{getattr(c,'laddr', '')}"
                    raddr = f"{getattr(c,'raddr', '')}"
                    conn_desc = f"Conn: laddr={laddr} raddr={raddr} status={getattr(c,'status','')}"
                    try:
                        if query.lower() in conn_desc.lower():
                            self.signals.result.emit("REG", parent_label, "Connection matched (no addresses shared)")
                            self.signals.log.emit(f"Found connection matching '{query}' (no addresses shared)")
                            found_match = True
                    except Exception:
                        continue
                if found_match and self.auto_dump_cb.isChecked() and pid not in self.auto_dumped_pids:
                    self.auto_dumped_pids.add(pid)
                    self.on_log(f"Auto-dump triggered for PID {pid}")
                    dump_thread = threading.Thread(target=self._auto_dump_worker, args=(pid,), daemon=True)
                    dump_thread.start()
                    log_to_discord("dump", "⚠️ Auto-dump triggered", "Auto-dump triggered (redacted).")
            except psutil.NoSuchProcess:
                continue
            except Exception as e:
                self.signals.log.emit(f"Error inspecting explorer process: {e}")
                logging.error(f"inspect_explorer_processes error: {e}")
                log_to_discord("error", "⚠️ Explorer inspect error", "Error inspecting explorer (redacted).")
                continue

    def _auto_dump_worker(self, pid):
        try:
            outfile = Path.cwd()/f"explorer_{pid}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.dmp"
            self.on_log(f"[auto-dump] creating dump for PID {pid} -> {outfile}")
            self.create_process_dump(pid, str(outfile))
            self.on_log(f"[auto-dump] dump created: {outfile}")
            log_to_discord("dump", "💾 Auto-dump created", "Auto-dump created (redacted).")
        except Exception as e:
            self.on_log(f"[auto-dump] failed for PID {pid}: {e}")
            log_to_discord("error", "⚠️ Auto-dump failed", "Auto-dump failed (redacted).")

    def create_process_dump(self, pid: int, out_path: str):
        procdump_exe = "procdump.exe"
        proc_path = shutil.which(procdump_exe)
        if not proc_path:
            local = Path.cwd() / procdump_exe
            if local.exists():
                proc_path = str(local)
        if not proc_path:
            raise FileNotFoundError("procdump.exe not found in PATH or current folder. Place procdump.exe alongside the app or in PATH.")
        cmd = [proc_path, "-ma", str(pid), str(out_path)]
        subprocess.run(cmd, check=True)

# ---------------- Logs page ----------------
class LogsPage(QWidget):
    def __init__(self):
        super().__init__()
        self.setFont(BASE_FONT)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12,12,12,12)
        title = QLabel("Logs")
        title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        layout.addWidget(title)
        self.log_view = QTextEdit(); self.log_view.setReadOnly(True)
        layout.addWidget(self.log_view, 1)
        btn_row = QHBoxLayout()
        self.btn_clear = QPushButton("Clear"); self.btn_send = QPushButton("Send to Discord")
        btn_row.addStretch(); btn_row.addWidget(self.btn_clear); btn_row.addWidget(self.btn_send)
        layout.addLayout(btn_row)
        self.btn_clear.clicked.connect(self.log_view.clear)
        self.btn_send.clicked.connect(self.send_logs)

    def append(self, text):
        self.log_view.append(text)

    def send_logs(self):
        text = self.log_view.toPlainText() or "(no logs)"
        send_ui_logs_async(REPORT_CHANNEL_ID, text, True)
        QMessageBox.information(self, "Logs", "Logs sent to Discord.")

# ---------------- Settings page ----------------
class SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFont(BASE_FONT)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12,12,12,12)
        title = QLabel("Settings")
        title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        layout.addWidget(title)
        # Change password
        self.lbl_current = QLabel("Change password (will be persisted to Discord storage, not local).")
        layout.addWidget(self.lbl_current)
        self.new_pass = QLineEdit(); self.new_pass.setPlaceholderText("New password"); self.new_pass.setEchoMode(QLineEdit.Password)
        layout.addWidget(self.new_pass)
        self.btn_change = QPushButton("Change password")
        self.btn_change.clicked.connect(self.on_change)
        layout.addWidget(self.btn_change)
        layout.addStretch()

    def on_change(self):
        global CURRENT_USER
        if not CURRENT_USER or CURRENT_USER == "unknown":
            QMessageBox.warning(self, "No user", "No currently logged in user.")
            return
        newp = self.new_pass.text().strip()
        if not newp:
            QMessageBox.warning(self, "Error", "Enter a new password.")
            return
        hashed = hash_password(newp)
        self.btn_change.setEnabled(False); self.btn_change.setText("Sending...")
        ok, info = send_login_messages_async(CURRENT_USER, hashed, timeout=12.0)
        if ok:
            log_to_discord("database", "🗃️ Bruger ændret", f" sat til kategori **{hash_password}**")
            QMessageBox.information(self, "OK", "Password updated. Discord storage notified.")
            self.btn_change.setEnabled(True); self.btn_change.setText("Change password")
            self.new_pass.clear()
        else:
            QMessageBox.critical(self, "Error", f"Could not update password: {info}")
            self.btn_change.setEnabled(True); self.btn_change.setText("Change password")
            

class ScanAllPage(QWidget):
    def __init__(self):
        super().__init__()
        self.setFont(BASE_FONT)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)

        title = QLabel("Scan Alt")
        title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        layout.addWidget(title)

        self.btn_start_scanalt = QPushButton("🔘 Start Scan Alt")
        self.btn_start_scanalt.clicked.connect(self.on_start_clicked)
        layout.addWidget(self.btn_start_scanalt)

        self.lbl_status = QLabel("Status: Klar til scanning")
        layout.addWidget(self.lbl_status)

        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        layout.addWidget(self.log_box, 1)

    def append_log(self, text):
        """Tilføjer tekst til logfeltet med tidsstempel."""
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_box.append(f"[{ts}] {text}")
        print(f"[ScanAlt] {text}")  # fallback til konsol


    def on_start_clicked(self):
        """Starter scanning i baggrundstråd."""
        self.btn_start_scanalt.setEnabled(False)
        self.lbl_status.setText("Scanner...")
        self.append_log("🔍 Starter fuld scanning af systemet...")
        t = threading.Thread(target=self.run_full_scan)
        t.start()


    def scan_drive(self, drive_info, results_queue, matcher):
        """Scanner et enkelt drev efter signaturer med fokus på eksterne drev (stabil version med fejlbeskyttelse)."""
        drive_results = []
        try:
            drive_path = drive_info["path"]
            is_removable = drive_info.get("is_removable", False)
        except Exception:
            results_queue.put(drive_results)
            return

        drive_type = "Eksternt" if is_removable else drive_info.get('type', 'Local').capitalize()
        drive_info_str = (
            f"🔍 Scanner drev: {drive_path}\n"
            f"   💿 Type: {drive_type}\n"
            f"   💾 Filsystem: {drive_info.get('filesystem','?')}"
        )
        if drive_info.get("volume_name"):
            drive_info_str += f"\n   📝 Volumen: {drive_info.get('volume_name')}"
        self.append_log(drive_info_str)

        try:
            for root, dirs, files in os.walk(drive_path, topdown=True, onerror=None):
                try:
                    # spring systemmapper over for at undgå adgangsfejl
                    lower_root = root.lower()
                    if (
                        lower_root.startswith("c:\\windows")
                        or "system volume information" in lower_root
                        or "$recycle.bin" in lower_root
                    ):
                        continue

                    for f in files:
                        try:
                            matches = matcher.find_matches(f)
                            if not matches:
                                continue

                            full_path = os.path.join(root, f)
                            extra_info = {}
                            creation_time = None

                            if is_removable:
                                try:
                                    file_size = os.path.getsize(full_path)
                                    creation_time = datetime.datetime.fromtimestamp(
                                        os.path.getctime(full_path)
                                    ).strftime("%Y-%m-%d %H:%M:%S")
                                    extra_info = {
                                        "size": file_size,
                                        "created": creation_time,
                                        "drive_type": drive_info.get("type"),
                                        "volume_name": drive_info.get("volume_name")
                                    }
                                except Exception:
                                    extra_info = {}

                            for match in matches:
                                if isinstance(match, dict):
                                    cat = match.get("category", "<ukendt>")
                                    sig = match.get("signature", match.get("label", match.get("meta", "<ukendt>")))
                                elif isinstance(match, (list, tuple)) and len(match) >= 2:
                                    cat = match[0]
                                    sig = match[1]
                                else:
                                    cat = "<ukendt>"
                                    sig = str(match)

                                entry = {
                                    "category": cat,
                                    "path": full_path,
                                    "signature": sig,
                                    "is_removable": bool(is_removable)
                                }
                                if is_removable:
                                    entry["info"] = extra_info

                                drive_results.append(entry)

                                if is_removable:
                                    self.append_log(f"[{cat}] 🔍 Fundet på eksternt drev: {f} ({creation_time or 'ukendt tidspunkt'})")
                                else:
                                    self.append_log(f"[{cat}] Fundet: {f} i {root}")

                        except PermissionError:
                            self.append_log(f"🚫 Ingen adgang til fil: {f}")
                            continue
                        except Exception as e:
                            self.append_log(f"⚠️ Fejl ved scanning af fil {f}: {e}")

                except PermissionError:
                    self.append_log(f"🚫 Ingen adgang til mappe: {root}")
                    continue
                except Exception as e:
                    self.append_log(f"⚠️ Fejl i mappe {root}: {e}")
                    continue

        except Exception as e:
            self.append_log(f"❌ Fejl ved scanning af drev {drive_path}: {e}")

        results_queue.put(drive_results)


    def scan_registry_for_signatures(self, signatures):
        """Scanner kendte registry-lokationer for signaturer."""
        results = []
        try:
            import winreg
        except Exception:
            self.append_log("⚠️ Registry-scan ikke mulig (ikke-Windows eller winreg mangler).")
            return results

        registry_targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"System\CurrentControlSet\Services"),
            (winreg.HKEY_CURRENT_USER, r"Software")
        ]

        check_substrings = set()
        for cat, entries in signatures.items():
            for e in entries:
                for k in ("meta", "label", "raw"):
                    v = e.get(k)
                    if v:
                        check_substrings.add(str(v).lower())

        for hive, keypath in registry_targets:
            try:
                with winreg.OpenKey(hive, keypath, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as base_key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(base_key, i)
                            i += 1
                            val_s = (str(name) + " " + str(value)).lower()
                            for sub in check_substrings:
                                if sub in val_s:
                                    results.append({
                                        "hive": hive,
                                        "key": keypath,
                                        "name": name,
                                        "value": str(value),
                                        "matched": sub
                                    })
                                    self.append_log(f"[REG] Match i {keypath} -> {name} ({sub})")
                                    break
                        except OSError:
                            break
            except PermissionError:
                self.append_log(f"⚠️ Ingen adgang til registry key: {keypath}")
            except Exception:
                pass

        return results


    def run_full_scan(self):
        """Scanner alle drev + registry og sender rapport til Discord."""
        import traceback
        import queue as _queue
        try:
            results = []
            drives = get_all_drives()
            username = getattr(self, "username", "ukendt_bruger")
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            results_queue = _queue.Queue()
            self.append_log(f"🚀 'Scan Alt' startet af {username} kl. {ts}")

            matcher = SignatureMatcher(SIGNATURES)

            threads = []
            for drive_info in drives:
                try:
                    drive_type = "Eksternt" if drive_info.get("is_removable") else drive_info.get('type', 'Local').capitalize()
                    self.append_log(
                        f"📁 Starter scanning af {drive_type} drev: {drive_info.get('path')}\n"
                        f"   💾 Type: {drive_info.get('type')}\n"
                        f"   📀 Filsystem: {drive_info.get('filesystem')}"
                    )
                    t = threading.Thread(target=self.scan_drive, args=(drive_info, results_queue, matcher), daemon=True)
                    threads.append(t)
                    t.start()
                except Exception as e:
                    self.append_log(f"⚠️ Fejl ved start af scanning af {drive_info.get('path','ukendt drev')}: {e}")

            for t in threads:
                try:
                    t.join()
                except Exception as e:
                    self.append_log(f"⚠️ Thread-fejl: {e}")

            while not results_queue.empty():
                try:
                    drive_results = results_queue.get_nowait()
                    if isinstance(drive_results, list):
                        results.extend(drive_results)
                except Exception as e:
                    self.append_log(f"⚠️ Kunne ikke hente resultater: {e}")

            total = len(results)
            self.append_log(f"✅ Drev-scan færdig — {total} matches fundet")

            # Registry-scan
            registry_matches = []
            try:
                registry_matches = self.scan_registry_for_signatures(SIGNATURES)
                if registry_matches:
                    self.append_log(f"⚠️ Registry-scan fandt {len(registry_matches)} match(es).")
                else:
                    self.append_log("✅ Registry-scan ingen match fundet.")
            except Exception as e:
                self.append_log(f"⚠️ Fejl ved registry-scan: {e}")

            # Byg rapporttekst og send til Discord
            try:
                preview = ""
                for r in results[:10]:
                    signature = r.get("category", "Ukendt kategori")
                    path = os.path.basename(r.get("path", ""))
                    preview += f"• `{signature}` — `{path}`\n"

                msg = (
                    f"**🧩 Scan Alt Rapport**\n"
                    f"👤 Bruger: `{username}`\n"
                    f"🕒 Tidspunkt: `{ts}`\n"
                    f"💾 Fundet i alt: **{total}**\n\n"
                    f"{preview or 'Ingen fundne filer.'}"
                )

                send_ui_logs_async(REPORT_CHANNEL_ID, msg, True)
                self.append_log("📤 Rapport sendt til Discord (REPORT).")

                # Registry fund separat
                if registry_matches:
                    desc = ""
                    for m in registry_matches[:30]:
                        key = m.get("key", "<key>")
                        name = m.get("name", "<name>")
                        matched = m.get("matched", "<matched>")
                        desc += f"• `{key}` — `{name}` (matched: `{matched}`)\n"

                    reg_msg = (
                        f"**⚠️ Registry Fund - ScanAlt**\n"
                        f"👤 Bruger: `{username}`\n"
                        f"🕒 Tidspunkt: `{ts}`\n\n"
                        f"{desc}"
                    )
                    send_ui_logs_async(REPORT_CHANNEL_ID, reg_msg, True)
                    self.append_log("📤 Registry-rapport sendt til Discord.")
            except Exception as e:
                self.append_log(f"⚠️ Kunne ikke sende rapport til Discord: {e}")

            self.append_log(f"✅ Færdig — samlet matches: {total}  | registry matches: {len(registry_matches)}")
            self.lbl_status.setText("✅ Færdig")

        except Exception as e:
            self.append_log(f"❌ Kritisk fejl i run_full_scan: {e}\n{traceback.format_exc()}")
            try:
                username = getattr(self, "username", "ukendt_bruger")
                ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                err_msg = f"⚠️ Fejl under Scan Alt\nBruger: `{username}`\nTidspunkt: `{ts}`\nFejl: {e}"
                send_ui_logs_async(REPORT_CHANNEL_ID, err_msg, True)
            except Exception:
                pass
        finally:
            try:
                self.btn_start_scanalt.setEnabled(True)
                self.append_log("🔁 Scan afsluttet (failsafe aktiv)")
            except Exception:
                pass
            
# ---------------- MainWindow with sidebar + stacked content ----------------
class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Cheater Exposed Scanner")
        self.resize(1300, 840)
        self.setFont(BASE_FONT)
        self.setStyleSheet(self.main_qss())

        main_layout = QHBoxLayout(self)
        main_layout.setContentsMargins(0,0,0,0)
        # Sidebar (left)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(10,10,10,10)
        sb_layout.setSpacing(8)

        logo = QLabel("Cheater Exposed Scanner")
        logo.setFont(QFont("Segoe UI", 18, QFont.Weight.Bold))
        logo.setStyleSheet("color: #ffd7ff; margin-bottom:12px; letter-spacing:2px;")
        sb_layout.addWidget(logo, alignment=Qt.AlignLeft)

        self.btn_home = sidebar_button("  Home")
        self.btn_scanner = sidebar_button("  Scanner")
        self.btn_scanalt = sidebar_button('Scan Alt')
        self.btn_logs = sidebar_button("  Logs")
        self.btn_settings = sidebar_button("  Settings")
        sb_layout.addWidget(self.btn_home)
        sb_layout.addWidget(self.btn_scanner)
        sb_layout.addWidget(self.btn_logs)
        sb_layout.addWidget(self.btn_settings)
        sb_layout.addWidget(self.btn_scanalt)
        sb_layout.addStretch()
        # Bottom small info
        self.lbl_user_small = QLabel("Not logged in")
        self.lbl_user_small.setStyleSheet("color:#d0bfff; font-size:11px;")
        sb_layout.addWidget(self.lbl_user_small, alignment=Qt.AlignLeft)

        # Main content (right)
        content_frame = QFrame()
        content_layout = QVBoxLayout(content_frame)
        content_layout.setContentsMargins(12,12,12,12)
        self.stack = QStackedWidget()
        content_layout.addWidget(self.stack)

        # --- HOME page with cards (real data) ---
        self.page_home = QWidget()
        home_l = QVBoxLayout(self.page_home)
        top_row = QHBoxLayout()
        # three cards: user, files, discord
        self.card_user = QFrame(); self.card_user.setObjectName("card"); cu = QVBoxLayout(self.card_user)
        self.lbl_user = QLabel("Bruger: -"); self.lbl_user.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        self.lbl_last_login = QLabel("Sidste login: -")
        cu.addWidget(self.lbl_user); cu.addWidget(self.lbl_last_login)
        self.card_files = QFrame(); self.card_files.setObjectName("card"); cf = QVBoxLayout(self.card_files)
        self.lbl_files = QLabel("Fundne filer: 0"); self.lbl_files.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        cf.addWidget(self.lbl_files)
        self.card_discord = QFrame(); self.card_discord.setObjectName("card"); cd = QVBoxLayout(self.card_discord)
        self.lbl_discord = QLabel("Discord: 🔴 Offline"); self.lbl_discord.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        cd.addWidget(self.lbl_discord)
        top_row.addWidget(self.card_user); top_row.addWidget(self.card_files); top_row.addWidget(self.card_discord)
        home_l.addLayout(top_row)

        # Real-time system monitor row (small bars)
        monitor_row = QHBoxLayout()

        home_l.addLayout(monitor_row)

        home_l.addSpacing(12)
        # quick actions row
        actions_row = QHBoxLayout()
        self.btn_quick_scan = QPushButton("Quick scan"); self.btn_quick_scan.setFixedHeight(36)
        self.btn_quick_export = QPushButton("Export report"); self.btn_quick_export.setFixedHeight(36)
        actions_row.addStretch(); actions_row.addWidget(self.btn_quick_scan); actions_row.addWidget(self.btn_quick_export)
        home_l.addLayout(actions_row)
        home_l.addStretch()

        # instantiate pages for scanner / logs / settings
        self.scanner_page = ScannerPage()
        self.logs_page = LogsPage()
        self.settings_page = SettingsPage()
        self.scanall_page = ScanAllPage()


        # add to stack
        self.stack.addWidget(self.page_home)    # idx 0
        self.stack.addWidget(self.scanner_page) # idx 1
        self.stack.addWidget(self.logs_page)    # idx 2
        self.stack.addWidget(self.settings_page)# idx 3
        self.stack.addWidget(self.scanall_page)   # idx 4

        main_layout.addWidget(sidebar)
        main_layout.addWidget(content_frame, 1)

        # wire sidebar buttons
        self.btn_home.clicked.connect(lambda: self.switch_page(0))
        self.btn_scanner.clicked.connect(lambda: self.switch_page(1))
        self.btn_logs.clicked.connect(lambda: self.switch_page(2))
        self.btn_settings.clicked.connect(lambda: self.switch_page(3))
        self.btn_scanalt.clicked.connect(lambda: self.switch_page(4))


        # Login page is separate; create and connect
        self.login_page = LoginPage()
        self.login_page.login_success.connect(self.on_login_success)

        # Effects for fade (one effect per card)
        self.card_effects = []
        for c in (self.card_user, self.card_files, self.card_discord):
            eff = QGraphicsOpacityEffect(c)
            c.setGraphicsEffect(eff)
            eff.setOpacity(0.0)
            self.card_effects.append(eff)

        # show login dialog at start
        self.update_user_display()

        # Timer to refresh home stats (real data)
        self.home_timer = QTimer(self)
        self.home_timer.timeout.connect(self.update_home_stats)
        self.home_timer.start(1500)  # 1.5s

        # Timer to refresh system monitor
        self.sys_timer = QTimer(self)
        self.sys_timer.timeout.connect(self.update_system_monitor)
        self.sys_timer.start(1000)

        # wire quick buttons
        self.btn_quick_scan.clicked.connect(lambda: self.switch_page(1))
        self.btn_quick_export.clicked.connect(self.scanner_page.on_export_clicked)

    def main_qss(self) : return """
    
    QWidget {
        background-color: #000000;
        color: #00FF00;
        font-family: Consolas, 'Courier New', monospace;
    }

    /* Sidebar */
    #sidebar {
        background-color: #0a0a0a;
        border-right: 1px solid #003300;
    }
    #sidebar QLabel {
        color: #00FF00;
    }

    QPushButton#sidebarBtn {
        font-size: 13px;
        text-align: left;
        padding: 8px 12px;
        border: none;
        color: #00FF00;
        background-color: transparent;
        border-radius: 6px;
    }
    QPushButton#sidebarBtn:hover {
        background-color: rgba(0, 255, 0, 0.15);
        color: #b6ffb6;
    }
    QPushButton#sidebarBtn:pressed {
        background-color: rgba(0, 255, 0, 0.25);
    }

    /* Cards / Panels */
    QFrame#card {
        background-color: #0d0d0d;
        border-radius: 10px;
        padding: 12px;
        border: 1px solid #00FF00;
    }

    /* Buttons */
    QPushButton {
        border: none;
        border-radius: 8px;
        padding: 8px 14px;
        color: #00FF00;
        background-color: #003300;
        font-weight: bold;
    }
    QPushButton:hover {
        background-color: #00aa00;
        color: black;
    }
    QPushButton:pressed {
        background-color: #009900;
        color: black;
    }

    /* Labels */
    QLabel {
        color: #00FF00;
        font-size: 13px;
    }

    /* Status badges */
    QLabel[status="online"] {
        color: #00FF00;
        font-weight: 600;
    }
    QLabel[status="offline"] {
        color: #008000;
    }

    QScrollBar:vertical {
        background: #0d0d0d;
        width: 8px;
        margin: 0px 0px 0px 0px;
    }
    QScrollBar::handle:vertical {
        background: #006600;
        border-radius: 4px;
    }
    QScrollBar::handle:vertical:hover {
        background: #00ff00;
    }
    QScrollBar:horizontal {
        background: #0d0d0d;
        height: 8px;
        margin: 0px 0px 0px 0px;
    }
    QScrollBar::handle:horizontal {
        background: #006600;
        border-radius: 4px;
    }
    QScrollBar::handle:horizontal:hover {
        background: #00ff00;
    }
    """


    def update_user_display(self):
        global CURRENT_USER
        if CURRENT_USER and CURRENT_USER != "unknown":
            self.lbl_user_small.setText(f"User: {CURRENT_USER}")
            self.lbl_user.setText(f"Bruger: {CURRENT_USER}")
        else:
            self.lbl_user_small.setText("Not logged in")
            self.lbl_user.setText("Bruger: -")
        # call update_home_stats once to refresh other fields
        self.update_home_stats()

    def update_home_stats(self):
        # update last login for current user if available
        if CURRENT_USER in logins and logins[CURRENT_USER].get("last_login"):
            dt = datetime.datetime.fromtimestamp(logins[CURRENT_USER]["last_login"])
            last = dt.strftime("%Y-%m-%d %H:%M:%S")
        else:
            last = "-"
        self.lbl_last_login.setText(f"Sidste login: {last}")
        # files found (count top-level items on scanner tree)
        try:
            count = self.scanner_page.results_tree.topLevelItemCount()
        except Exception:
            count = 0
        self.lbl_files.setText(f"Fundne filer: {count}")
        # discord status
        self.lbl_discord.setText("Discord: 🟢 Online" if client and client.is_ready() else "Discord: 🔴 Offline")

    def update_system_monitor(self):
        try:
            cpu = int(psutil.cpu_percent(interval=None))
            mem = int(psutil.virtual_memory().percent)
            procs = len(psutil.pids())
            self.cpu_label.setText(f"CPU: {cpu}%")
            self.cpu_bar.setValue(cpu)
            self.ram_label.setText(f"RAM: {mem}%")
            self.ram_bar.setValue(mem)
            self.proc_label.setText(f"Procs: {procs}")
        except Exception as e:
            logging.debug(f"system monitor error: {e}")

    def show_splash(self):
        """Safe splash without QPainter destruction bug."""
        pixmap = QPixmap(400, 200)
        pixmap.fill(QColor("#1b0630"))

        painter = QPainter()
        painter.begin(pixmap)
        painter.setPen(QColor("#ffd7ff"))
        painter.setFont(QFont("Segoe UI", 24, QFont.Weight.Bold))
        painter.drawText(pixmap.rect(), Qt.AlignCenter, "Cheater Exposed Scanner")
        painter.end()  # <- vigtig!

        splash = QSplashScreen(pixmap)
        splash.show()
        QTimer.singleShot(900, splash.close)

    def show_login_window(self):
        """Open login as a dialog-like separate window and block until login or exit."""
        dlg = QDialog(self)
        dlg.setWindowTitle("Cheater Exposed Scanner (Login)")
        dlg.setModal(True)
        dlg.setWindowFlag(Qt.Window)
        dlg.setMinimumSize(720, 420)
        lay = QVBoxLayout(dlg)
        lay.addWidget(self.login_page)
        def on_success():
            dlg.accept()
        self.login_page.login_success.connect(on_success)
        dlg.exec()

    def on_login_success(self):
        """Called when login succeeded."""
        self.update_user_display()
        self.fade_to_main_dashboard()
        log_to_discord("user", "🔐 UI Login", "En bruger åbnede dashboardet.")

    def fade_to_main_dashboard(self):
        # Ensure main window visible and animate cards (sequential fade using small timers)
        self.show()
        self.raise_()
        self.activateWindow()

        self.switch_page(0)  # Home

        # simple fade-in per card using QPropertyAnimation (no setDelay)
        durations = [300, 380, 460]
        for idx, eff in enumerate(self.card_effects):
            anim = QPropertyAnimation(eff, b"opacity")
            anim.setDuration(durations[idx])
            anim.setStartValue(0.0)
            anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.InOutCubic)
            # schedule start slightly staggered using singleShot timers
            QTimer.singleShot(idx * 120, anim.start)
        # ensure update_user_display after animation started
        QTimer.singleShot(700, self.update_user_display)

    def switch_page(self, idx):
        self.stack.setCurrentIndex(idx)
        if idx == 1:
            self.scanner_page.on_status("Ready")
            

ADMIN_ROLES = {
    "1434916716672192623": {"name": "Senior Admin", "permissions": ["create", "delete", "modify", "view", "backup", "stats", "categories", "view_db"]},
    "1434916766579949770": {"name": "Admin", "permissions": ["create", "delete", "view", "stats"]},
    "1434916769989922827": {"name": "Moderator", "permissions": ["view", "stats"]}
}
USER_CATEGORIES = {
    "standard": {"name": "Standard", "max_days": 30},
    "premium": {"name": "Premium", "max_days": 90},
    "trial": {"name": "Trial", "max_days": 7}
}
            

# ---------------- Discord slash commands (essential ones) ----------------
@client.tree.command(name="opret", description="Opret en ny bruger")
@app_commands.describe(brugernavn="Brugernavn", kodeord="Kodeord", kategori="Kategori", dage="Dage")
async def opret_bruger(interaction: discord.Interaction, brugernavn: str, kodeord: str, kategori: str = "standard", dage: Optional[int] = None):
    user_permissions=set()
    for role in interaction.user.roles:
        if str(role.id) in ADMIN_ROLES:
            user_permissions.update(ADMIN_ROLES[str(role.id)]["permissions"])
    if "create" not in user_permissions:
        await interaction.response.send_message("❌ Du har ikke tilladelse!", ephemeral=True); return
    if interaction.channel_id != int(KOMMANDO_KANAL_ID):
        await interaction.response.send_message("❌ Denne kommando kan kun bruges i den dedikerede kanal!", ephemeral=True); return
    if kategori not in USER_CATEGORIES:
        await interaction.response.send_message(f"❌ Ugyldig kategori. Vælg: {', '.join(USER_CATEGORIES.keys())}", ephemeral=True); return
    if brugernavn in logins:
        await interaction.response.send_message(f"❌ Brugernavn '{brugernavn}' eksisterer allerede!", ephemeral=True); return

    created_time = datetime.datetime.now()
    if dage is None:
        dage = USER_CATEGORIES[kategori]["max_days"]
    expires_time = created_time + datetime.timedelta(days=dage)

    stats["total_logins_created"] += 1
    stats["logins_per_category"][kategori] += 1
    stats["actions_per_admin"][interaction.user.name] += 1

    logins[brugernavn] = {
        "hash": hash_password(kodeord),
        "created": created_time.timestamp(),
        "expires": expires_time.timestamp(),
        "created_by": str(interaction.user.id),
        "category": kategori,
        "last_login": None,
        "login_count": 0
    }

    # persist to storage channel
    await send_to_login_channel(client, brugernavn, logins[brugernavn]["hash"])

    # also post to read channel for local GUI convenience if channels differ
    if LOGIN_READ_KANAL_ID != LOGIN_STORAGE_KANAL_ID:
        channel = client.get_channel(int(LOGIN_READ_KANAL_ID))
        if channel:
            await channel.send(f"LOGIN_DATA:{brugernavn}:{logins[brugernavn]['hash']}")

    await log_admin_action(client, "Bruger oprettet", brugernavn, interaction.user.name)

    embed = discord.Embed(title="✅ Bruger Oprettet", description=(
        f"**Brugernavn:** {brugernavn}\n"
        f"**Udløber:** <t:{int(expires_time.timestamp())}:F>\n"
        f"**Oprettet af:** {interaction.user.name}"
    ), color=discord.Color.green())
    await interaction.response.send_message(embed=embed, ephemeral=False)

@client.tree.command(name="slet", description="Slet en bruger fra systemet")
@app_commands.describe(brugernavn="Brugernavn")
async def slet_bruger(interaction: discord.Interaction, brugernavn: str):
    user_permissions=set()
    for role in interaction.user.roles:
        if str(role.id) in ADMIN_ROLES:
            user_permissions.update(ADMIN_ROLES[str(role.id)]["permissions"])
    if "delete" not in user_permissions:
        await interaction.response.send_message("❌ Du har ikke tilladelse til at slette brugere!", ephemeral=True)
        return
    if interaction.channel_id != int(KOMMANDO_KANAL_ID):
        await interaction.response.send_message("❌ Denne kommando kan kun bruges i den dedikerede kanal!", ephemeral=True)
        return
    if brugernavn not in logins:
        await interaction.response.send_message(f"❌ Bruger '{brugernavn}' findes ikke!", ephemeral=True)
        return

    del logins[brugernavn]

    storage_channel = interaction.client.get_channel(int(LOGIN_STORAGE_KANAL_ID))
    read_channel = interaction.client.get_channel(int(LOGIN_READ_KANAL_ID))
    for channel in [storage_channel, read_channel]:
        if channel:
            async for message in channel.history(limit=None):
                if message.author == interaction.client.user and message.content.startswith(f"LOGIN_DATA:{brugernavn}:"):
                    try:
                        await message.delete()
                    except Exception:
                        pass
                    break

    await log_admin_action(client, "Bruger slettet", brugernavn, interaction.user.name)
    await interaction.response.send_message(f"🗑️ Bruger '{brugernavn}' er blevet slettet", ephemeral=False)

@client.tree.command(name="backup", description="Opret manuel backup af systemet")
async def create_manual_backup(interaction: discord.Interaction):
    user_permissions=set()
    for role in interaction.user.roles:
        if str(role.id) in ADMIN_ROLES:
            user_permissions.update(ADMIN_ROLES[str(role.id)]["permissions"])
    if "backup" not in user_permissions:
        await interaction.response.send_message("❌ Du har ikke tilladelse til oprette backups!", ephemeral=True)
        return
    if interaction.channel_id != int(KOMMANDO_KANAL_ID):
        await interaction.response.send_message("❌ Denne kommando kan kun bruges i den dedikerede kanal!", ephemeral=True)
        return
    backup_file = create_backup()
    await log_admin_action(client, "Manuel backup", backup_file, interaction.user.name)
    embed = discord.Embed(title="📦 Manuel Backup Oprettet", description=f"Backup gemt som: {backup_file}", color=discord.Color.green())
    await interaction.response.send_message(embed=embed)

@client.tree.command(name="database2", description="Vis eller eksporter databaseinformation")
@app_commands.describe(handling="vælg mellem 'oversigt', 'udløbne' eller 'eksport'")
async def database_kommando(interaction: discord.Interaction, handling: str):
    user_permissions=set()
    for role in interaction.user.roles:
        if str(role.id) in ADMIN_ROLES:
            user_permissions.update(ADMIN_ROLES[str(role.id)]["permissions"])
    if "view_db" not in user_permissions:
        await interaction.response.send_message("❌ Du har ikke tilladelse til at bruge denne kommando!", ephemeral=True)
        return

    if interaction.channel_id != int(KOMMANDO_KANAL_ID):
        await interaction.response.send_message("❌ Denne kommando kan kun bruges i den dedikerede kanal!", ephemeral=True)
        return

    handling = handling.lower()
    if handling == "oversigt":
        total = len(logins)
        pr_kategori = {k: 0 for k in USER_CATEGORIES.keys()}
        for l in logins.values():
            if l["category"] in pr_kategori:
                pr_kategori[l["category"]] += 1
        oversigt = "\n".join([f"**{k.capitalize()}:** {v}" for k, v in pr_kategori.items()])
        embed = discord.Embed(
            title="📊 Database Oversigt",
            description=f"**Antal brugere:** {total}\n\n{oversigt}",
            color=discord.Color.blue()
        )
        await interaction.response.send_message(embed=embed)

    elif handling == "udløbne":
        now = datetime.datetime.now().timestamp()
        expired = [b for b, data in logins.items() if data["expires"] < now]
        if not expired:
            await interaction.response.send_message("✅ Ingen udløbne brugere fundet.", ephemeral=False)
        else:
            liste = "\n".join(expired[:30])  # begræns visning
            embed = discord.Embed(title="⚠️ Udløbne Brugere", description=liste, color=discord.Color.orange())
            await interaction.response.send_message(embed=embed)

    elif handling == "eksport":
        try:
            filename = f"database_backup_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(logins, f, indent=4, ensure_ascii=False)
            await interaction.response.send_message(
                content=f"📁 Database eksporteret som `{filename}`",
                file=discord.File(filename)
            )
        except Exception as e:
            await interaction.response.send_message(f"❌ Fejl ved eksport: {e}", ephemeral=True)

    else:
        await interaction.response.send_message("❌ Ugyldig handling! Brug: `oversigt`, `udløbne`, eller `eksport`", ephemeral=True)
        
@client.tree.command(name="database", description="Vis alle registrerede brugere")
async def vis_database(interaction: discord.Interaction):
    # Check om brugeren har den rette rolle
    if not any(role.id == GODKENDT_ROLLE_ID for role in interaction.user.roles):
        await interaction.response.send_message("❌ Du har ikke tilladelse til at bruge denne kommando!", ephemeral=True)
        return

    # Check om vi er i den rette kanal
    if interaction.channel_id != KOMMANDO_KANAL_ID:
        await interaction.response.send_message("❌ Denne kommando kan kun bruges i den dedikerede kanal!", ephemeral=True)
        return

    if not logins:
        await interaction.response.send_message("📝 Ingen logins er oprettet endnu!", ephemeral=False)
        return

    login_list = "\n".join([f"👤 {username}" for username in logins.keys()])
    embed = discord.Embed(
        title="🗄️ Database Oversigt",
        description=f"**Registrerede brugere:**\n{login_list}",
        color=discord.Color.blue()
    )
    await interaction.response.send_message(embed=embed, ephemeral=False)
            

def run_discord_bot():
    """
    Runs the discord bot in a separate thread using asyncio.run.
    This keeps the bot's loop isolated to that background thread.
    """
    async def start_bot():
        try:
            if not DISCORD_TOKEN:
                logging.info("DISCORD_TOKEN not set — discord client will not start.")
                return
            await client.start(DISCORD_TOKEN)
        except Exception as e:
            logging.error(f"[discord] client stopped: {e}")
        finally:
            try:
                await client.close()
            except Exception:
                pass

    try:
        asyncio.run(start_bot())
    except Exception as e:
        logging.error(f"[discord] run loop error: {e}")

if __name__ == "__main__":
    import sys
    from PySide6.QtWidgets import QApplication
    import asyncio, threading, logging

    # (valgfrit) start discord i baggrund
    if not DISCORD_TOKEN:
        logging.warning("DISCORD_TOKEN is tom.")
    else:
        t_bot = threading.Thread(target=run_discord_bot, daemon=True)
        t_bot.start()

    # ⚠️ Først nu oprettes QApplication
    app = QApplication(sys.argv)

    # Nu må vi oprette MainWindow (som laver widgets)
    main_win = MainWindow()
    main_win.show_splash()
    main_win.show_login_window()

    if CURRENT_USER == "unknown":
        sys.exit(0)

    main_win.show()
    sys.exit(app.exec())
