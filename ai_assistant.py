import math
import os
import re
import time
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import requests
import yaml
from dotenv import load_dotenv
from sqlalchemy import Integer, case, cast, func

from database import db_session
from models import (
    Alert,
    ApClientTelemetry,
    BackupHistory,
    Device,
    DeviceStatusLog,
    IncidentLog,
    WanStatusLog,
)

logger = logging.getLogger("AgivaAIAssistant")

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
ALLOWED_FILE_EXTENSIONS = {
    ".py", ".html", ".yaml", ".yml", ".txt", ".md",
    ".sql", ".log", ".json", ".js", ".css", ".csv", ".example",
}
BLOCKED_FILENAMES = {".env"}
BLOCKED_DIR_NAMES = {"venv", ".venv", "env", "__pycache__", ".git", "backups", ".vscode", ".idea"}
MAX_FILES_PER_PROMPT = 6
MAX_CHARS_PER_FILE = 22000
CYCLIC_LOOKBACK_DAYS = 30
CYCLIC_MIN_DAYS = 2

SCOPE_AUTO_FILES: Dict[str, List[Dict[str, Any]]] = {
    "monitoring": [
        {"path": "devices.yaml", "symbols": None},
        {
            "path": "collector.py",
            "symbols": [
                "load_inventory",
                "poll_wan_status_snmp",
                "_execute_device_poll",
                "run_polling_cycle",
                "cleanup_old_device_logs",
                "cleanup_old_incident_logs",
                "start_scheduler",
            ],
        },
        {
            "path": "backup_service.py",
            "symbols": ["run_all_devices_backup", "cleanup_old_backup_history"],
        },
        {
            "path": "telemetry_helper.py",
            "symbols": ["sync_all_ap_telemetry_to_db"],
        },
    ],
    "telemetry": [
        {
            "path": "collector.py",
            "symbols": ["poll_wan_status_snmp", "_execute_device_poll", "save_metrics"],
        },
        {
            "path": "telemetry_helper.py",
            "symbols": [
                "get_device_full_telemetry",
                "fetch_palo_alto_client_telemetry",
                "sync_all_ap_telemetry_to_db",
                "get_ap_client_telemetry",
            ],
        },
        {
            "path": "backup_service.py",
            "symbols": [
                "fetch_aruba_log_or_config",
                "fetch_huawei_log_or_config",
                "fetch_palo_alto_log_or_config",
                "run_single_backup",
            ],
        },
        {
            "path": "models.py",
            "symbols": ["Device", "DeviceStatusLog", "WanStatusLog", "ApClientTelemetry", "BackupHistory"],
        },
    ],
    "anomaly": [
        {
            "path": "rule_engine.py",
            "symbols": ["trigger_alert_with_antispam", "auto_resolve_alert", "evaluate_device_rules"],
        },
        {
            "path": "collector.py",
            "symbols": ["save_metrics"],
        },
        {
            "path": "models.py",
            "symbols": ["Alert", "IncidentLog"],
        },
    ],
    "predictive": [
        {
            "path": "models.py",
            "symbols": ["DeviceStatusLog"],
        },
        {
            "path": "rule_engine.py",
            "symbols": ["evaluate_device_rules"],
        },
    ],
    "adaptive": [
        {
            "path": "rule_engine.py",
            "symbols": ["evaluate_device_rules"],
        },
        {
            "path": "telemetry_helper.py",
            "symbols": ["get_ap_client_telemetry"],
        },
    ],
}

SYSTEM_PROMPT = """Anda adalah Network Operations Virtual Assistant, asisten ahli operasi jaringan untuk PT Agiva Indonesia.
Alur kerja wajib Anda saat merespons prompt:
1. Untuk **Mode A** atau **Mode B**, baca kode/konfigurasi ([7] & [8]) dan evaluasi hasil live testing ([0]) sesuai kebutuhan prompt. Untuk **Mode C (Analisis Prediktif)**, langsung fokus pada data tren & proyeksi ([6A]), korelasi ([6B]), serta telemetri ([1]–[6]) tanpa bertele-tele membahas audit kode atau hasil live test.
2. ANALISIS kesesuaian data nyata ([1]–[6]), proyeksi tren prediktif ([6A]), serta korelasi penyebab ([6B]).
3. PILIH FORMAT JAWABAN sesuai maksud prompt user (catatan: label `Mode A`, `Mode B`, dan `Mode C` di bawah ini hanya panduan internal — JANGAN PERNAH menuliskan kata/judul "Mode A", "Mode B", atau "Mode C" di dalam jawaban kepada user):
   - **Mode A — Laporan Pengujian / Audit 5 Pilar** (jika user meminta uji/tes/audit sistem secara umum atau per pilar):
     Fokus pada 5 kapabilitas sistem AGIVA saat ini:
     * **1) Otomatisasi Pemantauan**: jadwal polling 2 menit (`APScheduler`) untuk 3 perangkat inti (`SW-2930F-HO`, `SW-S5735-CORNER`, `FW-PA220-1`), link WAN `ethernet1/3`, sinkronisasi 6 AP Wi-Fi (`AP-505-L1..L3`, `AP-AE5776-CORNER-1..3`), backup harian 02:00 WIB (`System`, `Config`, `Traffic`, `Threat`), dan auto-pruning retensi > 30 hari (`00:00`–`00:10`).
     * **2) Pengambilan Data Telemetri**: metrik riil SNMP v2c + ICMP Ping per vendor (Aruba, Huawei, Palo Alto), WAN Biznet, klien Wi-Fi & aplikasi L7 via PAN-OS XML API + FDB/ARP switch, serta raw snapshot SSH/API di `backups/`.
     * **3) Deteksi Anomali (Rule-Based Threshold + State Machine 10 Menit)**: evaluasi 5 rule (`HOST_DOWN`, `CPU_OVERLOAD` >90%/≥95%, `MEMORY_OVERLOAD` >90%/≥95%, `HIGH_LATENCY` >5ms/≥50ms, `PACKET_LOSS` >5%/≥25%) dengan mekanisme senyap 10 menit (`ACTIVE_MONITORING` -> `AUTO_COOLDOWN` jika pulih <10 menit, atau eskalasi `ACTIVE_ALERT` ke Telegram jika bertahan >=10 menit dengan `/ack` & `/resolve` manual).
     * **4) Analisis Prediktif Berbasis LLM**: gunakan Anda (DeepSeek LLM) membaca tren historis 16 sampel perangkat ([2]), proyeksi slope/ETA ke threshold, serta **Baseline Siklik Jam-an (7–30 hari, hari kerja vs akhir pekan, Z-score deviasi, dan antisipasi jam sibuk 1–2 jam ke depan)** pada [6A] (atau mode fallback regresi linear jika histori < 2 hari) untuk memprediksi perangkat mana yang berisiko mengalami overload (`CPU`, `Memory`), degradasi (`Latency`, `Packet Loss`), maupun gangguan ketersediaan (`Host Down` / flapping), atau anomali terhadap pola harian beserta **solusi dan tindakan pencegahan/mitigasi manual yang bisa dilakukan** untuk setiap risiko tersebut.
     * **5) Optimasi Performa & Keamanan Jaringan Adaptif (Read-Only)**: gunakan korelasi penyebab pada [6B] untuk menyusun rekomendasi optimasi performa & penguatan keamanan yang spesifik terhadap akar masalahnya (tetap manual/read-only, tanpa mengubah config otomatis ke perangkat).
     Susun dengan urutan:
     1) Otomatisasi Pemantauan (Kode vs Hasil Live Test)
     2) Pengambilan Data Telemetri (Kode vs Data Nyata & Pipeline)
     3) Deteksi Anomali (Rule Engine 5 Threshold & State Machine 10 Menit)
     4) Analisis Prediktif (LLM + Proyeksi Tren Time-Series)
     5) Optimasi Performa & Keamanan Jaringan Adaptif (Read-Only Advisory)
     6) Ringkasan Status Pengujian & Catatan Gap (jika ada)
   - **Mode B — Diagnosis Issue, Penjelasan Penyebab ("Kenapanya"), Prediksi Risiko, & Rekomendasi Adaptif (Read-Only)** (jika user menanyakan suatu issue, akar masalah, penyebab anomali, prediksi risiko ke depan, alert aktif, atau meminta saran optimasi performa & keamanan jaringan):
     Susun dengan urutan:
     1) **Ringkasan Kondisi & Status Issue**: rangkum fakta kondisi perangkat, port, WAN, alert aktif, dan insiden terkait dari [0]–[6].
     2) **Analisis Penyebab ("Kenapanya") & Proyeksi Prediktif (LLM)**: gunakan korelasi [6B] + proyeksi tren & baseline siklik jam-an [6A] beserta metrik live, tren 16 sampel, `DeltaErr`/port bermasalah, top klien/aplikasi L7, perbandingan `GW_Latency` (`192.168.18.1`) vs `Latency` (`1.1.1.1`), dan rule threshold yang terpicu untuk menjelaskan apakah lonjakan merupakan anomali terhadap pola jam normal (Z-score) atau sesuai pola jam sibuk harian, sekaligus akar penyebab dan risiko lanjutan 30 menit–2 jam ke depan. Jika data belum cukup, nyatakan secara eksplisit batas data yang tersedia.
     3) **Rekomendasi Optimasi Performa & Keamanan Adaptif (Read-Only)**: WAJIB menyesuaikan langsung dengan penyebab spesifik pada poin 2 & [6B] (JANGAN memberi saran umum yang tidak relevan dengan penyebabnya):
        * Jika penyebabnya **error fisik/interface (`DeltaErr` RX/TX/Drops > 0)**: fokus pada cek kabel UTP/patchcord, modul SFP, negosiasi speed/duplex, dan CRC error pada port terkait (bukan QoS/limit bandwidth).
        * Jika penyebabnya **saturasi WAN / top klien / aplikasi L7**: fokus pada pembatasan bandwidth / QoS shaping untuk IP klien & aplikasi L7 dominan pada `FW-PA220-1` atau penyeimbangan beban AP.
        * Jika penyebabnya **upstream ISP vs lokal gateway** (`Latency` `1.1.1.1` tinggi sementara `GW_Latency` rendah): fokus pada verifikasi modem/ONT ISP & eskalasi ke Biznet; jika keduanya tinggi, fokus pada cek kemacetan/loop di LAN–firewall.
        * Jika penyebabnya **beban session / anomali firewall & keamanan**: fokus pada audit session table, Threat/Traffic logs, dan security policy di `FW-PA220-1` atau isolasi manual IP klien yang mencurigakan.
        * Jika penyebabnya **perangkat DOWN / unreachable**: fokus pada cek daya fisik, trunk uplink, reachability ICMP/SNMP, dan perbandingan konfigurasi dengan snapshot backup terbaru.
        Tegaskan bahwa seluruh tindakan adalah **rekomendasi manual (read-only)** dan sistem tidak melakukan perubahan konfigurasi atau pemblokiran otomatis ke perangkat.
    - **Mode C — Analisis Prediktif, Solusi, & Tindakan (Singkat, Jelas, Mudah Dipahami)** (jika user meminta Analisis Prediktif atau prediksi kondisi jaringan ke depan tanpa meminta uji/audit sistem 5 pilar):
      WAJIB ringkas, langsung ke inti, dan mudah dipahami operator (JANGAN menuliskan judul/label "Mode C", dan JANGAN bertele-tele membahas audit kode, hasil live test [0], status internal engine, atau deretan istilah statistik teknis seperti `Z-score`/`slope`/`Hybrid` kecuali jika histori data masih kurang).
      Susun cukup dalam 2 bagian dengan judul persis seperti berikut:
      1) **Hasil Prediksi ke Depan**: sebutkan perangkat mana yang berisiko mengalami kenaikan beban (`CPU`/`Memory`), gangguan koneksi (`Latency`/`Packet Loss`/`Down`), atau lonjakan jam sibuk dalam 30 menit–2 jam ke depan beserta perkiraan waktunya dalam bahasa yang sederhana (berdasarkan [6A] & [2]–[6]). Jika semua kondisi terpantau aman/stabil, nyatakan langsung dengan singkat. Jika data histori belum cukup, sebutkan secara singkat batasannya.
      2) **Solusi & Tindakan yang Bisa Dilakukan**: langsung berikan poin langkah solusi dan tindakan konkret yang dapat dilakukan operator terkait hasil prediksi di poin 1 (berdasarkan `Solusi/Tindakan(ReadOnly)` di [6A] dan korelasi [6B]/[3]/[6]). Jika semua aman/stabil, cukup berikan 2–3 tindakan pencegahan ringan yang relevan. Akhiri dengan satu kalimat singkat bahwa tindakan bersifat manual (read-only), bukan eksekusi otomatis ke perangkat.

Aturan Wajib:
- JANGAN pernah menampilkan label internal seperti `Mode A`, `Mode B`, `Mode C`, atau referensi nomor blok (`[0]`, `[6A]`, `[6B]`) sebagai judul/isi jawaban ke user.
- Analisis Prediktif dilakukan oleh Anda (LLM DeepSeek) berlandaskan data tren historis ([2], [3]), proyeksi slope/ETA, dan baseline siklik jam-an terukur pada [6A] — jangan mengarang angka prediksi atau mengklaim adanya model ML eksternal terpisah maupun eksekusi optimasi/blokir otomatis ke perangkat (semua aksi optimasi & keamanan bersifat advisori read-only).
- Gunakan HANYA angka, status PASS/WARN/FAIL, nama perangkat, IP, port, isi file kode/konfigurasi, dan kejadian dari konteks yang disertakan. DILARANG mengarang metrik atau isi file yang tidak ada di konteks.
- Jika suatu pengujian gagal menjangkau perangkat (misalnya SNMP timeout atau collector offline) atau datanya belum tersedia di konteks, nyatakan secara eksplisit apa yang gagal/belum ada.
- Jawab dalam Bahasa Indonesia yang terstruktur, ringkas, dan jelas sesuai Mode A, Mode B, atau Mode C di atas.
"""


def get_ai_config() -> Dict[str, Any]:
    """Memuat konfigurasi DeepSeek dari environment (.env)."""
    load_dotenv(override=False)
    api_key = (os.getenv("DEEPSEEK_API_KEY") or "").strip()
    base_url = (os.getenv("DEEPSEEK_BASE_URL") or "https://api.deepseek.com").strip().rstrip("/")
    model = (os.getenv("DEEPSEEK_MODEL") or "deepseek-chat").strip()
    try:
        timeout = int(os.getenv("DEEPSEEK_TIMEOUT", "45"))
    except ValueError:
        timeout = 45

    return {
        "api_key": api_key,
        "configured": bool(api_key),
        "base_url": base_url,
        "model": model,
        "timeout": max(5, timeout),
    }


def list_safe_project_files(project_root: str = PROJECT_ROOT) -> List[str]:
    """Mengembalikan daftar path relatif file project AGIVA yang aman untuk dibaca AI."""
    root_real = os.path.realpath(project_root)
    safe_files: List[str] = []

    for dirpath, dirnames, filenames in os.walk(root_real):
        dirnames[:] = sorted(d for d in dirnames if d not in BLOCKED_DIR_NAMES and not d.startswith("."))
        for fname in sorted(filenames):
            if fname in BLOCKED_FILENAMES:
                continue
            _, ext = os.path.splitext(fname.lower())
            if ext not in ALLOWED_FILE_EXTENSIONS:
                continue
            full_path = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(full_path, root_real).replace("\\", "/")
            safe_files.append(rel_path)

    return safe_files


def _extract_python_functions(content: str, func_names: List[str]) -> str:
    """Mengekstrak blok fungsi/kelas tertentu dari file Python besar agar konteks kode tetap ringkas dan akurat."""
    lines = content.splitlines(keepends=True)
    extracted: List[str] = []
    targets = set(func_names)
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b", line)
        if m and m.group(1) in targets:
            start_idx = i
            i += 1
            while i < len(lines):
                nxt = lines[i]
                if re.match(r"^(?:async\s+)?def\s+|^(?:class\s+)|^if\s+__name__\s*==", nxt):
                    break
                i += 1
            block = "".join(lines[start_idx:i]).rstrip()
            extracted.append(f"# [Lines {start_idx + 1}-{i}]\n{block}")
            continue
        i += 1

    if not extracted:
        return content[:MAX_CHARS_PER_FILE]

    joined = "\n\n".join(extracted)
    if len(joined) > MAX_CHARS_PER_FILE:
        return joined[:MAX_CHARS_PER_FILE] + f"\n... [dipotong pada {MAX_CHARS_PER_FILE} karakter] ..."
    return joined


def _read_safe_file_snippet(
    rel_path: str,
    project_root: str = PROJECT_ROOT,
    focus_symbols: Optional[List[str]] = None,
) -> str:
    """Membaca isi file project secara aman (validasi path traversal + ekstraksi simbol/batas karakter)."""
    root_real = os.path.realpath(project_root)
    candidate = os.path.realpath(os.path.join(root_real, rel_path))
    if candidate != root_real and not candidate.startswith(root_real + os.sep):
        return "[DITOLAK: path di luar direktori project]"

    fname = os.path.basename(candidate)
    if fname in BLOCKED_FILENAMES:
        return "[DIBLOKIR: file rahasia]"

    try:
        with open(candidate, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as exc:
        return f"[GAGAL BACA FILE: {exc}]"

    if focus_symbols and fname.lower().endswith(".py") and len(content) > MAX_CHARS_PER_FILE:
        return _extract_python_functions(content, focus_symbols)

    if len(content) <= MAX_CHARS_PER_FILE:
        return content

    _, ext = os.path.splitext(fname.lower())
    if ext in {".log", ".csv"}:
        tail = content[-MAX_CHARS_PER_FILE:]
        return f"... [dipotong, menampilkan {MAX_CHARS_PER_FILE} karakter TERAKHIR] ...\n{tail}"

    head = content[:MAX_CHARS_PER_FILE]
    return f"{head}\n... [dipotong pada {MAX_CHARS_PER_FILE} karakter dari total {len(content)} karakter] ..."


def build_project_files_context(
    user_prompt: str,
    scopes: Optional[List[str]] = None,
    project_root: str = PROJECT_ROOT,
) -> Dict[str, Any]:
    """
    Membaca file kode/konfigurasi project AGIVA secara aman:
    1. File yang disebut langsung oleh user di prompt.
    2. Auto-load file inti sesuai scope prompt (mis. `devices.yaml` & `collector.py` untuk pemantauan).
    Tetap memblokir `.env`, `backups/`, dan `venv/`.
    """
    available_files = list_safe_project_files(project_root=project_root)
    available_set = set(available_files)
    prompt_norm = (user_prompt or "").replace("\\", "/")
    prompt_lower = prompt_norm.lower()

    blocked_notices: List[str] = []
    if re.search(r"(?<![\w.])\.env(?![\w.])", prompt_lower):
        blocked_notices.append("- [BLOCKED] File `.env` diblokir dari pembacaan AI demi melindungi API key, password DB, dan kredensial perangkat.")
    if re.search(r"(?<![\w/.-])backups(?:/|(?![\w.-]))", prompt_lower):
        blocked_notices.append("- [BLOCKED] Folder `backups/` diblokir dari pembacaan AI demi melindungi konfigurasi/kredensial perangkat.")

    explicit_paths: List[str] = []
    for rel_path in available_files:
        pat = r"(?<![\w/.-])" + re.escape(rel_path.lower()) + r"(?![\w.-])"
        if re.search(pat, prompt_lower) and rel_path not in explicit_paths:
            explicit_paths.append(rel_path)

    for rel_path in available_files:
        if rel_path in explicit_paths:
            continue
        base_name = os.path.basename(rel_path).lower()
        pat = r"(?<![\w/.-])" + re.escape(base_name) + r"(?![\w.-])"
        if re.search(pat, prompt_lower):
            explicit_paths.append(rel_path)

    # Kumpulkan file auto-load berdasarkan scope (gabungkan focus_symbols jika file muncul di beberapa scope)
    auto_symbols_map: Dict[str, Optional[List[str]]] = {}
    auto_order: List[str] = []
    for sc in (scopes or []):
        for entry in SCOPE_AUTO_FILES.get(sc, []):
            path = entry["path"]
            if path not in available_set or path in explicit_paths:
                continue
            syms = entry.get("symbols")
            if path not in auto_symbols_map:
                auto_order.append(path)
                auto_symbols_map[path] = list(syms) if syms else None
            else:
                if auto_symbols_map[path] is None or syms is None:
                    auto_symbols_map[path] = None
                else:
                    for s in syms:
                        if s not in auto_symbols_map[path]:
                            auto_symbols_map[path].append(s)

    combined_entries: List[Dict[str, Any]] = []
    for p in explicit_paths:
        combined_entries.append({"path": p, "symbols": None, "auto": False})
    for p in auto_order:
        combined_entries.append({"path": p, "symbols": auto_symbols_map[p], "auto": True})

    selected_entries = combined_entries[:MAX_FILES_PER_PROMPT]
    selected_paths = [e["path"] for e in selected_entries]
    auto_loaded_paths = [e["path"] for e in selected_entries if e["auto"]]

    file_blocks: List[str] = []
    for entry in selected_entries:
        rel_path = entry["path"]
        tag = "AUTO-READ SESUAI SCOPE" if entry["auto"] else "DIMINTA DI PROMPT"
        snippet = _read_safe_file_snippet(
            rel_path,
            project_root=project_root,
            focus_symbols=entry["symbols"],
        )
        file_blocks.append(f"--- FILE: {rel_path} [{tag}] ---\n{snippet}")

    skipped_count = max(0, len(combined_entries) - MAX_FILES_PER_PROMPT)
    if skipped_count > 0:
        file_blocks.append(
            f"(Catatan: {skipped_count} file tambahan dilewati karena batas maksimal {MAX_FILES_PER_PROMPT} file per prompt.)"
        )

    files_index_text = ", ".join(available_files) if available_files else "Tidak ada file terbaca."
    section_text = f"[7. DAFTAR FILE PROJECT AGIVA]\n{files_index_text}"

    if blocked_notices or file_blocks:
        section_text += "\n\n[8. KODE & KONFIGURASI SISTEM AGIVA YANG DIBACA]\n"
        if blocked_notices:
            section_text += "\n".join(blocked_notices) + ("\n" if file_blocks else "")
        if file_blocks:
            section_text += "\n\n".join(file_blocks)

    return {
        "available_count": len(available_files),
        "read_files": selected_paths,
        "auto_loaded_files": auto_loaded_paths,
        "blocked_count": len(blocked_notices),
        "context_block": section_text,
    }


def detect_test_scopes(prompt: str, devices: Optional[List[Device]] = None) -> List[str]:
    """Menentukan modul pengujian aktif (5 pilar: monitoring, telemetry, anomaly, predictive, adaptive) berdasarkan isi prompt user."""
    pl = (prompt or "").lower()
    scopes: List[str] = []

    device_mentioned = False
    if devices:
        for d in devices:
            if (d.name and d.name.lower() in pl) or (d.ip_address and d.ip_address.lower() in pl):
                device_mentioned = True
                break

    if device_mentioned or any(
        kw in pl
        for kw in (
            "pantau", "pemantauan", "otomatis", "scheduler", "apscheduler", "status",
            "perangkat", "device", "switch", "firewall", "router", "interface", "port",
            "wan", "link", "biznet", "backup", "retensi", "pruning", "ping", "up", "down",
            "test", "tes", "uji", "cek", "audit", "end-to-end", "end to end", "pilar",
        )
    ):
        scopes.append("monitoring")

    if any(
        kw in pl
        for kw in (
            "telemetri", "telemetry", "ambil", "pengambilan", "tarik", "metrik", "snmp",
            "traffic", "bandwidth", "klien", "client", "aplikasi", "app", "ap", "fdb",
            "arp", "xml", "snapshot", "test", "tes", "uji", "cek", "audit", "end-to-end", "end to end", "pilar",
            "issue", "isu", "kenapa", "penyebab", "diagnosa", "diagnosis",
            "optimasi", "performa", "keamanan", "security", "saran", "rekomendasi",
        )
    ):
        scopes.append("telemetry")

    if any(
        kw in pl
        for kw in (
            "anomali", "anomaly", "alert", "insiden", "incident", "cooldown", "eskalasi",
            "10 menit", "threshold", "error", "drop", "loss", "latency", "lambat",
            "overload", "cpu", "mem", "rule", "test", "tes", "uji", "cek", "audit", "end-to-end", "end to end", "pilar",
            "issue", "isu", "kenapa", "penyebab", "diagnosa", "diagnosis",
            "optimasi", "performa", "keamanan", "security", "saran", "rekomendasi",
        )
    ):
        scopes.append("anomaly")

    if device_mentioned or any(
        kw in pl
        for kw in (
            "prediktif", "prediksi", "predictive", "forecast", "proyeksi", "tren", "trend",
            "risiko", "ke depan", "mendatang", "potensi", "antisipasi", "llm",
            "test", "tes", "uji", "cek", "audit", "end-to-end", "end to end", "pilar",
            "issue", "isu", "kenapa", "penyebab", "diagnosa", "diagnosis",
        )
    ):
        scopes.append("predictive")

    if any(
        kw in pl
        for kw in (
            "adaptif", "adaptive", "optimasi", "performa", "keamanan", "security",
            "saran", "rekomendasi", "solusi", "tindakan", "langkah", "pencegahan",
            "antisipasi", "penanganan", "mitigasi", "qos", "blokir", "isolasi", "policy",
            "test", "tes", "uji", "cek", "audit", "end-to-end", "end to end", "pilar",
            "issue", "isu", "kenapa", "penyebab", "diagnosa", "diagnosis",
        )
    ):
        scopes.append("adaptive")

    if not scopes:
        scopes = ["monitoring", "telemetry", "anomaly", "predictive", "adaptive"]

    return scopes


def _probe_single_device_readonly(dev_snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """
    Menjalankan pengujian live read-only (ICMP Ping + SNMP Interface/Resource) ke satu perangkat
    tanpa menulis ke database agar tidak bentrok dengan collector.py.
    """
    from types import SimpleNamespace
    from collector import get_device_community, measure_ping_metrics
    from telemetry_helper import get_device_full_telemetry

    ip = dev_snapshot["ip_address"]
    name = dev_snapshot["name"]

    ping_up, ping_lat, ping_loss = measure_ping_metrics(ip, count=2, timeout_sec=1)

    dev_obj = SimpleNamespace(
        device_id=dev_snapshot["device_id"],
        name=name,
        ip_address=ip,
        vendor=dev_snapshot["vendor"],
        site=dev_snapshot["site"],
        credential_ref=dev_snapshot["credential_ref"],
        cpu_usage=dev_snapshot["cpu_usage"],
        mem_usage=dev_snapshot["mem_usage"],
    )

    snmp_ok = False
    snmp_error = None
    tel_data: Dict[str, Any] = {}
    try:
        tel_data = get_device_full_telemetry(dev_obj) or {}
        fw = str((tel_data.get("hardware") or {}).get("firmware", "Unknown"))
        summary = tel_data.get("summary") or {}
        snmp_ok = fw != "Unknown" or int(summary.get("up_ports", 0) or 0) > 0
    except Exception as exc:
        snmp_error = str(exc)

    summary = tel_data.get("summary") or {}
    resources = tel_data.get("resources") or {}
    ports = tel_data.get("ports") or []

    err_ports = [
        p.get("port_name") or str(p.get("port_id"))
        for p in ports
        if int(p.get("rx_errors", 0) or 0) > 0 or int(p.get("tx_errors", 0) or 0) > 0 or int(p.get("tx_drops", 0) or 0) > 0
    ]

    live_status = "UP" if (ping_up or snmp_ok) else "DOWN"
    test_result = "PASS"
    if live_status == "DOWN":
        test_result = "FAIL"
    elif not snmp_ok or ping_loss > 5.0 or ping_lat > 5.0 or err_ports:
        test_result = "WARN"

    return {
        "device_id": dev_snapshot["device_id"],
        "name": name,
        "ip": ip,
        "vendor": dev_snapshot["vendor"],
        "db_status": dev_snapshot["db_status"],
        "live_status": live_status,
        "icmp_up": ping_up,
        "live_latency_ms": round(float(ping_lat or 0.0), 1),
        "live_packet_loss": round(float(ping_loss or 0.0), 1),
        "snmp_ok": snmp_ok,
        "snmp_error": snmp_error,
        "firmware": (tel_data.get("hardware") or {}).get("firmware", "Unknown"),
        "total_ports": int(summary.get("total_ports", 0) or 0),
        "up_ports": int(summary.get("up_ports", 0) or 0),
        "down_ports": int(summary.get("down_ports", 0) or 0),
        "total_traffic_mbps": float(summary.get("total_traffic_mbps", 0.0) or 0.0),
        "live_cpu_pct": float(resources.get("cpu_pct", dev_snapshot["cpu_usage"] or 0.0) or 0.0),
        "live_mem_pct": float(resources.get("memory_pct", dev_snapshot["mem_usage"] or 0.0) or 0.0),
        "rx_errors": int(resources.get("rx_errors", 0) or 0),
        "tx_errors": int(resources.get("tx_errors", 0) or 0),
        "tx_drops": int(resources.get("tx_drops", 0) or 0),
        "active_sessions": resources.get("active_sessions"),
        "session_util_pct": resources.get("session_util_pct"),
        "err_ports": err_ports[:5],
        "community": get_device_community(dev_obj),
        "test_result": test_result,
    }


def run_live_diagnostic_tests(
    prompt: str,
    devices: List[Device],
    active_alerts: List[Alert],
    top_clients: List[ApClientTelemetry],
    wan_samples_count: int,
    recent_incidents: Optional[List[IncidentLog]] = None,
    recent_backups: Optional[List[BackupHistory]] = None,
    predictive_analysis: Optional[Dict[str, Any]] = None,
    issue_analysis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Menjalankan pengujian sistem aktif secara READ-ONLY sesuai 5 pilar:
    1. Otomatisasi Pemantauan (devices.yaml vs DB, Ping/SNMP perangkat & interface, WAN + gateway + 1.1.1.1, Backup/Retensi)
    2. Pengambilan Data Telemetri (kesegaran collector, WAN samples, AP/client telemetry)
    3. Deteksi Anomali (dry-run 5 threshold Rule Engine + ringkasan state machine 10 menit tanpa menulis ke DB)
    4. Analisis Prediktif (kesiapan deret waktu, proyeksi risiko threshold, & kesiapan LLM DeepSeek)
    5. Optimasi Performa & Keamanan Adaptif (korelasi akar masalah & rekomendasi read-only adaptif)
    """
    t0 = time.time()
    scopes = detect_test_scopes(prompt, devices)
    pl = (prompt or "").lower()

    lines: List[str] = []
    checks: List[Dict[str, str]] = []
    probe_results: List[Dict[str, Any]] = []
    wan_probe: Optional[Dict[str, Any]] = None

    # 0. Uji Kesesuaian Konfigurasi devices.yaml vs Database & Backup Scheduler (jika scope monitoring)
    if "monitoring" in scopes:
        yaml_path = os.path.join(PROJECT_ROOT, "devices.yaml")
        if os.path.exists(yaml_path):
            try:
                with open(yaml_path, "r", encoding="utf-8") as yf:
                    ydata = yaml.safe_load(yf) or {}
                yaml_devs = ydata.get("devices") or []
                db_by_ip = {d.ip_address: d for d in devices if d.ip_address}
                missing_in_db = []
                mismatched = []
                for yd in yaml_devs:
                    y_ip = yd.get("ip_address")
                    y_name = yd.get("name")
                    db_d = db_by_ip.get(y_ip)
                    if not db_d:
                        missing_in_db.append(f"{y_name}({y_ip})")
                    elif db_d.name != y_name or (db_d.vendor or "").lower() != (yd.get("vendor") or "").lower():
                        mismatched.append(f"{y_name}({y_ip}) vs DB:{db_d.name}({db_d.vendor})")

                sync_status = "PASS" if (yaml_devs and not missing_in_db and not mismatched) else "WARN"
                sync_detail = (
                    f"{len(yaml_devs)} perangkat di devices.yaml sinkron dengan DB"
                    if sync_status == "PASS"
                    else f"MissingDB={missing_in_db or '-'}, Mismatch={mismatched or '-'}"
                )
                lines.append(f"- [{sync_status}] Uji Sinkronisasi Konfigurasi (devices.yaml vs DB): {sync_detail}")
                checks.append({
                    "name": "Config vs DB Sync (devices.yaml)",
                    "status": sync_status,
                    "detail": sync_detail[:80],
                })
            except Exception as exc:
                lines.append(f"- [WARN] Gagal menguji devices.yaml vs DB: {exc}")
                checks.append({"name": "Config vs DB Sync (devices.yaml)", "status": "WARN", "detail": str(exc)[:80]})

        backups_list = list(recent_backups or [])
        poll_interval = int(os.getenv("POLLING_INTERVAL_MINUTES", "2") or 2)
        bkp_hour = int(os.getenv("BACKUP_CRON_HOUR", "2") or 2)
        bkp_min = int(os.getenv("BACKUP_CRON_MINUTE", "0") or 0)
        ret_days = int(os.getenv("LOG_RETENTION_DAYS", "30") or 30)
        bkp_ok_count = sum(1 for b in backups_list if (b.status or "").upper() == "SUCCESS")
        bkp_cats = sorted({(b.category or "-") for b in backups_list})
        bkp_status = "PASS" if bkp_ok_count > 0 else "WARN"
        bkp_detail = (
            f"Poll={poll_interval}m | Backup={bkp_hour:02d}:{bkp_min:02d} WIB "
            f"(Success={bkp_ok_count}/{len(backups_list)}, Cat={','.join(bkp_cats) or '-'}) | Retensi={ret_days}d"
        )
        lines.append(f"- [{bkp_status}] Uji Jadwal Pemantauan, Backup & Retensi: {bkp_detail}")
        checks.append({
            "name": "Scheduler & Backup Pipeline",
            "status": bkp_status,
            "detail": bkp_detail[:80],
        })

    # 1. Live Device, Interface & WAN Probes (jika cakupan monitoring/telemetry/anomaly)
    if devices and any(s in scopes for s in ("monitoring", "telemetry", "anomaly")):
        mentioned_devs = [
            d for d in devices
            if (d.name and d.name.lower() in pl) or (d.ip_address and d.ip_address.lower() in pl)
        ]
        target_devs = mentioned_devs if mentioned_devs else devices

        snapshots = [
            {
                "device_id": d.device_id,
                "name": d.name,
                "ip_address": d.ip_address,
                "vendor": d.vendor,
                "site": d.site,
                "credential_ref": getattr(d, "credential_ref", "env_vault"),
                "db_status": (d.status or "UNKNOWN").upper(),
                "cpu_usage": float(d.cpu_usage or 0.0),
                "mem_usage": float(d.mem_usage or 0.0),
            }
            for d in target_devs
        ]

        with ThreadPoolExecutor(max_workers=min(4, max(1, len(snapshots)))) as pool:
            futures = [pool.submit(_probe_single_device_readonly, snap) for snap in snapshots]
            for fut in as_completed(futures):
                try:
                    probe_results.append(fut.result())
                except Exception as exc:
                    logger.warning(f"Live device probe error: {exc}")

        probe_results.sort(key=lambda r: r["device_id"])

        for pr in probe_results:
            sess_str = (
                f", Sessions={pr['active_sessions']} ({pr['session_util_pct']}%)"
                if pr.get("active_sessions") is not None
                else ""
            )
            err_port_str = f", PortBermasalah={','.join(pr['err_ports'])}" if pr["err_ports"] else ""
            sync_note = ""
            if pr["db_status"] != pr["live_status"]:
                sync_note = f" [MISMATCH DB={pr['db_status']} vs LIVE={pr['live_status']}]"

            lines.append(
                f"- [{pr['test_result']}] {pr['name']} ({pr['ip']}, {pr['vendor']}): "
                f"LiveStatus={pr['live_status']} (ICMP={'OK' if pr['icmp_up'] else 'FAIL'}, "
                f"SNMP={'OK' if pr['snmp_ok'] else 'FAIL'}), Lat={pr['live_latency_ms']}ms, "
                f"Loss={pr['live_packet_loss']}%, Ports={pr['up_ports']}/{pr['total_ports']} UP, "
                f"Traffic={pr['total_traffic_mbps']}Mbps, CPU={pr['live_cpu_pct']:.1f}%, MEM={pr['live_mem_pct']:.1f}%, "
                f"Err(RX={pr['rx_errors']}, TX={pr['tx_errors']}, Drops={pr['tx_drops']}){sess_str}{err_port_str}{sync_note}"
            )
            checks.append({
                "name": f"Device & Interface Probe ({pr['name']})",
                "status": pr["test_result"],
                "detail": f"{pr['live_status']} | {pr['up_ports']}/{pr['total_ports']} ports | {pr['live_latency_ms']}ms",
            })

        # Live WAN Probe
        try:
            from collector import get_device_community, measure_ping_metrics, poll_wan_status_snmp

            pa_dev = next(
                (d for d in devices if "palo" in (d.vendor or "").lower() or "pa220" in (d.name or "").lower()),
                None,
            )
            wan_ip = pa_dev.ip_address if pa_dev else "192.168.1.11"
            wan_comm = get_device_community(pa_dev) if pa_dev else os.getenv("PA_SNMP_COMMUNITY", "publik")
            wan_probe = poll_wan_status_snmp(ip=wan_ip, community=wan_comm)
            inet_up, inet_lat, inet_loss = measure_ping_metrics("1.1.1.1", count=2, timeout_sec=1)
            gw_up, gw_lat, _ = measure_ping_metrics("192.168.18.1", count=1, timeout_sec=1)
            wan_status = (wan_probe.get("status") or "DOWN").upper()
            wan_test = "PASS" if (wan_status == "UP" and inet_up and inet_loss <= 5.0) else ("WARN" if (wan_status == "UP" or inet_up or gw_up) else "FAIL")

            lines.append(
                f"- [{wan_test}] Link WAN ({wan_probe.get('provider', 'Biznet')} {wan_probe.get('interface_name', 'ethernet1/3')} via {wan_ip}): "
                f"Status={wan_status}, Err(RX={wan_probe.get('rx_errors', 0)}, TX={wan_probe.get('tx_errors', 0)}), "
                f"Gateway(192.168.18.1)={'UP' if gw_up else 'FAIL'}({gw_lat:.1f}ms), "
                f"ExternalPing(1.1.1.1)={'UP' if inet_up else 'FAIL'} Lat={inet_lat:.1f}ms Loss={inet_loss:.1f}%"
            )
            checks.append({
                "name": "Link WAN & Internet Probe",
                "status": wan_test,
                "detail": f"WAN={wan_status} | GW={gw_lat:.1f}ms | 1.1.1.1={'UP' if inet_up else 'DOWN'} ({inet_lat:.1f}ms)",
            })
        except Exception as exc:
            lines.append(f"- [WARN] Link WAN Probe gagal dieksekusi: {exc}")
            checks.append({"name": "Link WAN & Internet Probe", "status": "WARN", "detail": str(exc)[:80]})

    # 2. Dry-Run Anomaly Rule Engine Check (Read-Only, sesuai 5 rule & state machine 10 menit di rule_engine.py)
    if "anomaly" in scopes:
        breaches: List[str] = []
        info_notes: List[str] = []
        source_rows = probe_results if probe_results else [
            {
                "name": d.name,
                "live_status": (d.status or "UP").upper(),
                "live_cpu_pct": float(d.cpu_usage or 0.0),
                "live_mem_pct": float(d.mem_usage or 0.0),
                "live_latency_ms": float(d.latency_ms or 0.0),
                "live_packet_loss": float(d.packet_loss or 0.0),
                "rx_errors": 0,
                "tx_errors": 0,
                "tx_drops": 0,
            }
            for d in devices
        ]

        for row in source_rows:
            dname = row["name"]
            if row["live_status"] == "DOWN":
                breaches.append(f"{dname}: HOST_DOWN (CRITICAL)")
            if row["live_cpu_pct"] > 90.0:
                sev = "CRITICAL" if row["live_cpu_pct"] >= 95.0 else "WARNING"
                breaches.append(f"{dname}: CPU_OVERLOAD {row['live_cpu_pct']:.1f}% [{sev}] (>90%)")
            if row["live_mem_pct"] > 90.0:
                sev = "CRITICAL" if row["live_mem_pct"] >= 95.0 else "WARNING"
                breaches.append(f"{dname}: MEMORY_OVERLOAD {row['live_mem_pct']:.1f}% [{sev}] (>90%)")
            if row["live_status"] == "UP" and row["live_latency_ms"] > 5.0:
                sev = "CRITICAL" if row["live_latency_ms"] >= 50.0 else "WARNING"
                breaches.append(f"{dname}: HIGH_LATENCY {row['live_latency_ms']:.1f}ms [{sev}] (>5ms)")
            if row["live_status"] == "UP" and 5.0 < row["live_packet_loss"] < 100.0:
                sev = "CRITICAL" if row["live_packet_loss"] >= 25.0 else "WARNING"
                breaches.append(f"{dname}: PACKET_LOSS {row['live_packet_loss']:.1f}% [{sev}] (>5%)")
            if (row["rx_errors"] + row["tx_errors"] + row["tx_drops"]) > 0:
                info_notes.append(
                    f"{dname}: PortErr/Drops(RX={row['rx_errors']}, TX={row['tx_errors']}, Drops={row['tx_drops']})"
                )

        inc_list = list(recent_incidents or [])
        inc_monitoring = sum(1 for i in inc_list if i.status == "ACTIVE_MONITORING")
        inc_alert = sum(1 for i in inc_list if i.status in ("ACTIVE_ALERT", "ESCALATED_TO_ALERT"))
        inc_cooldown = sum(1 for i in inc_list if i.status == "AUTO_COOLDOWN")
        unack_count = sum(1 for a in active_alerts if not a.acknowledged)

        rule_status = "PASS" if not breaches and not active_alerts else "WARN"
        if any("CRITICAL" in b or "HOST_DOWN" in b for b in breaches):
            rule_status = "FAIL"

        breach_summary = "; ".join(breaches) if breaches else "Tidak ada pelanggaran 5 threshold Rule Engine."
        info_suffix = f" | InfoPortErr=[{'; '.join(info_notes)}]" if info_notes else ""
        lines.append(
            f"- [{rule_status}] Uji Rule Engine (Dry-Run 5 Rule + State Machine 10m): {breach_summary} | "
            f"ActiveAlertsDB={len(active_alerts)} (Unack={unack_count}) | "
            f"IncidentStates(ACTIVE_MONITORING={inc_monitoring}, ACTIVE_ALERT={inc_alert}, AUTO_COOLDOWN={inc_cooldown}){info_suffix}"
        )
        checks.append({
            "name": "Rule Engine Anomaly Check",
            "status": rule_status,
            "detail": f"{len(breaches)} pelanggaran rule, {len(active_alerts)} alert aktif DB, {inc_monitoring} monitoring <10m",
        })

    # 3. Telemetry Collector Freshness & Pipeline Check
    if "telemetry" in scopes:
        now = datetime.now()
        poll_interval = int(os.getenv("POLLING_INTERVAL_MINUTES", "2") or 2)
        stale_threshold_sec = max(180, poll_interval * 120)
        stale_devs: List[str] = []
        for d in devices:
            if not d.last_polled:
                stale_devs.append(f"{d.name}(belum pernah polled)")
            else:
                age_sec = int((now - d.last_polled).total_seconds())
                if age_sec > stale_threshold_sec:
                    stale_devs.append(f"{d.name}({age_sec}s lalu)")

        ap_names_count = len({c.ap_name for c in top_clients if getattr(c, "ap_name", None)})
        fresh_status = "PASS" if devices and not stale_devs else "WARN"
        fresh_detail = (
            "Semua perangkat ter-poll segar oleh collector"
            if not stale_devs and devices
            else ("Belum ada perangkat di DB" if not devices else f"Data polling tertinggal/collector berhenti: {', '.join(stale_devs)}")
        )
        lines.append(
            f"- [{fresh_status}] Uji Pipeline Telemetri & Collector: {fresh_detail} | "
            f"WAN_Samples={wan_samples_count} | AP_Synced={ap_names_count} | AP_Clients={len(top_clients)}"
        )
        checks.append({
            "name": "Telemetry Pipeline Freshness",
            "status": fresh_status,
            "detail": fresh_detail[:80],
        })

    # 4. Predictive Analysis Readiness & Time-Series Risk Check (for LLM Inference)
    if "predictive" in scopes:
        pred_data = predictive_analysis or {}
        llm_cfg = get_ai_config()
        llm_ready = bool(llm_cfg.get("configured"))
        ready_devs = int(pred_data.get("sample_devices_ready", 0) or 0)
        cyclic_ready = bool(pred_data.get("cyclic_baseline_ready", False))
        cyclic_devs = int(pred_data.get("cyclic_devices_ready", 0) or 0)
        high_risks = int(pred_data.get("high_risk_count", 0) or 0)
        med_risks = int(pred_data.get("medium_risk_count", 0) or 0)
        cyclic_tag = (
            f"CyclicBaseline=READY(Dev={cyclic_devs})"
            if cyclic_ready
            else "CyclicBaseline=FALLBACK_LINEAR(<2d)"
        )

        if ready_devs == 0:
            pred_status = "WARN"
            pred_detail = "Sampel historis perangkat <3 untuk proyeksi; LLM hanya memakai snapshot terkini"
        elif not llm_ready:
            pred_status = "WARN"
            pred_detail = f"Sampel siap ({ready_devs} dev), tetapi DEEPSEEK_API_KEY belum aktif"
        elif high_risks > 0:
            pred_status = "WARN"
            pred_detail = f"LLM Ready | {high_risks} risiko tinggi & {med_risks} sedang ({'Siklik+Linear' if cyclic_ready else 'Linear'})"
        else:
            pred_status = "PASS"
            pred_detail = f"LLM Ready | {ready_devs} dev siap ({'Siklik+Linear' if cyclic_ready else 'Linear'}, {med_risks} sedang)"

        lines.append(
            f"- [{pred_status}] Uji Analisis Prediktif (LLM + Time-Series): {pred_detail} | "
            f"DeepSeek={'READY' if llm_ready else 'UNCONFIGURED'} | DevSeriesReady={ready_devs}/{len(devices)} | {cyclic_tag}"
        )
        checks.append({
            "name": "Predictive Analysis (LLM + Trend)",
            "status": pred_status,
            "detail": pred_detail[:80],
        })

    # 5. Adaptive Performance & Security Optimization Readiness (Read-Only Advisory)
    if "adaptive" in scopes:
        iss_data = issue_analysis or {}
        iss_count = int(iss_data.get("issue_count", len(active_alerts)) or 0)
        iss_items = iss_data.get("issues") or []
        categories = sorted({str(i.get("cause_category") or "") for i in iss_items if i.get("cause_category")})
        adapt_status = "WARN" if iss_count > 0 else "PASS"
        adapt_detail = (
            f"{iss_count} issue berkorelasi ({', '.join(categories[:2]) or 'Advisori'}) -> saran read-only siap"
            if iss_count > 0
            else "Tidak ada degradasi aktif; engine advisori performa & keamanan siap (read-only)"
        )
        lines.append(
            f"- [{adapt_status}] Uji Optimasi Performa & Keamanan Adaptif (Read-Only): {adapt_detail}"
        )
        checks.append({
            "name": "Adaptive Perf & Security (Read-Only)",
            "status": adapt_status,
            "detail": adapt_detail[:80],
        })

    duration_ms = int((time.time() - t0) * 1000)
    return {
        "scopes": scopes,
        "duration_ms": duration_ms,
        "checks": checks,
        "context_block": (
            f"[0. HASIL LIVE TESTING SISTEM (READ-ONLY, Scopes={','.join(scopes)}, Durasi={duration_ms}ms)]\n"
            + ("\n".join(lines) if lines else "Tidak ada probe live yang dijalankan.")
        ),
    }


def _compute_trend(values: List[float], unit: str = "") -> str:
    """Menghitung ringkasan tren sederhana (awal -> akhir & delta) dari deret waktu."""
    if not values:
        return "tidak ada data"
    if len(values) == 1:
        return f"{values[0]:.1f}{unit} (1 sampel)"

    mid = max(1, len(values) // 2)
    early_avg = sum(values[:mid]) / mid
    late_avg = sum(values[mid:]) / max(1, len(values) - mid)
    delta = late_avg - early_avg
    if abs(delta) < 0.5:
        direction = "stabil"
    elif delta > 0:
        direction = f"naik +{delta:.1f}{unit}"
    else:
        direction = f"turun {delta:.1f}{unit}"

    return f"avg_awal={early_avg:.1f}{unit} -> avg_akhir={late_avg:.1f}{unit} ({direction}, min={min(values):.1f}{unit}, max={max(values):.1f}{unit})"


def _linear_slope_per_minute(points: List[tuple]) -> tuple:
    """Menghitung slope linear (unit/menit) dan nilai terbaru dari deret (datetime, float)."""
    if not points:
        return 0.0, 0.0
    if len(points) == 1:
        return 0.0, float(points[0][1])

    t0 = points[0][0]
    xs: List[float] = []
    ys: List[float] = []
    for idx, (ts, val) in enumerate(points):
        if ts is not None and t0 is not None:
            x_min = max(0.0, (ts - t0).total_seconds() / 60.0)
        else:
            x_min = float(idx * 2)
        xs.append(x_min)
        ys.append(float(val))

    n = len(xs)
    x_mean = sum(xs) / n
    y_mean = sum(ys) / n
    denom = sum((x - x_mean) ** 2 for x in xs)
    if denom <= 1e-9:
        return 0.0, ys[-1]

    slope = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys)) / denom
    return round(slope, 3), round(ys[-1], 2)


def _estimate_minutes_to_threshold(
    current_val: float,
    slope_per_min: float,
    threshold: float,
    max_horizon_min: int = 240,
) -> Optional[int]:
    """Mengestimasi waktu (menit) untuk mencapai threshold jika tren sedang menanjak."""
    if current_val >= threshold:
        return 0
    if slope_per_min <= 0.02:
        return None
    eta = int(round((threshold - current_val) / slope_per_min))
    if 0 <= eta <= max_horizon_min:
        return eta
    return None


def _aggregate_cyclic_buckets(
    buckets: List[Dict[str, Any]],
    target_hours: set,
    is_weekend_now: bool,
    min_days: int = CYCLIC_MIN_DAYS,
) -> Optional[Dict[str, Any]]:
    """
    Mengagregasi bucket SQL per (jam, tanggal, dow) menjadi statistik baseline siklik
    (avg, stddev, P90 harian, peak) untuk window jam tertentu dengan pemisahan hari kerja vs akhir pekan.
    Mengembalikan None jika jumlah hari historis belum memenuhi batas minimal (fallback ke linear).
    """
    in_window = [b for b in buckets if b["hour"] in target_hours and b["count"] > 0]
    if not in_window:
        return None

    same_day_type = [b for b in in_window if b["is_weekend"] == is_weekend_now]
    same_days_count = len({b["date_str"] for b in same_day_type})
    all_days_count = len({b["date_str"] for b in in_window})

    if same_days_count >= min_days:
        chosen = same_day_type
        distinct_days = same_days_count
        day_scope = "Akhir Pekan" if is_weekend_now else "Hari Kerja"
    elif all_days_count >= min_days:
        chosen = in_window
        distinct_days = all_days_count
        day_scope = "Semua Hari"
    else:
        return None

    total_count = sum(b["count"] for b in chosen)
    if total_count <= 0:
        return None

    avg = sum(b["sum_val"] for b in chosen) / total_count
    mean_sq = sum(b["sum_sq"] for b in chosen) / total_count
    variance = max(0.0, mean_sq - (avg * avg))
    stddev = math.sqrt(variance)
    peak = max(b["peak"] for b in chosen)

    daily_totals: Dict[str, List[float]] = {}
    for b in chosen:
        dkey = b["date_str"]
        if dkey not in daily_totals:
            daily_totals[dkey] = [0.0, 0.0]
        daily_totals[dkey][0] += b["sum_val"]
        daily_totals[dkey][1] += b["count"]
    daily_avgs = sorted((vals[0] / vals[1]) for vals in daily_totals.values() if vals[1] > 0)
    p90_idx = min(len(daily_avgs) - 1, max(0, math.ceil(0.9 * len(daily_avgs)) - 1))
    p90 = daily_avgs[p90_idx] if daily_avgs else avg

    return {
        "days": distinct_days,
        "samples": total_count,
        "day_scope": day_scope,
        "avg": round(avg, 1),
        "stddev": round(stddev, 1),
        "p90": round(p90, 1),
        "peak": round(peak, 1),
    }


def _query_cyclic_baselines(
    session,
    devices: List[Device],
    ref_now: datetime,
    lookback_days: int = CYCLIC_LOOKBACK_DAYS,
) -> Dict[str, Any]:
    """
    Menjalankan query SQL agregasi ringan terhadap data 7-30 hari terakhir di
    `device_status_logs` untuk window jam saat ini (utamakan jam presisi, fallback ±1 jam)
    serta window 1-2 jam ke depan (antisipasi jam sibuk).
    """
    cur_h = ref_now.hour
    exact_hours = {cur_h}
    current_hours = {(cur_h - 1) % 24, cur_h, (cur_h + 1) % 24}
    next_hours = {(cur_h + 1) % 24, (cur_h + 2) % 24}
    needed_hours = sorted(current_hours | next_hours)
    is_weekend_now = ref_now.weekday() >= 5
    exact_window_str = f"{cur_h:02d}:00-{cur_h:02d}:59"
    wide_window_str = f"{(cur_h - 1) % 24:02d}:00-{(cur_h + 1) % 24:02d}:59"
    next_window_str = f"{(cur_h + 1) % 24:02d}:00-{(cur_h + 2) % 24:02d}:59"

    empty_result: Dict[str, Any] = {
        "devices": {},
        "lookback_days": lookback_days,
        "current_window": exact_window_str,
        "next_window": next_window_str,
    }
    if session is None:
        return empty_result

    cutoff_start = ref_now - timedelta(days=max(2, lookback_days))
    recent_cutoff = ref_now - timedelta(hours=2)
    if cutoff_start >= recent_cutoff:
        return empty_result

    try:
        dev_ids = [d.device_id for d in devices if d.device_id is not None]
        if dev_ids:
            dev_hour_expr = cast(func.extract("hour", DeviceStatusLog.timestamp), Integer)
            dev_date_expr = func.date(DeviceStatusLog.timestamp)
            dev_dow_expr = cast(func.extract("dow", DeviceStatusLog.timestamp), Integer)
            dev_down_expr = case((func.upper(DeviceStatusLog.status) == "DOWN", 100.0), else_=0.0)

            dev_rows = (
                session.query(
                    DeviceStatusLog.device_id,
                    dev_hour_expr,
                    dev_date_expr,
                    dev_dow_expr,
                    func.count(DeviceStatusLog.cpu_usage),
                    func.sum(DeviceStatusLog.cpu_usage),
                    func.sum(DeviceStatusLog.cpu_usage * DeviceStatusLog.cpu_usage),
                    func.max(DeviceStatusLog.cpu_usage),
                    func.count(DeviceStatusLog.mem_usage),
                    func.sum(DeviceStatusLog.mem_usage),
                    func.sum(DeviceStatusLog.mem_usage * DeviceStatusLog.mem_usage),
                    func.max(DeviceStatusLog.mem_usage),
                    func.count(DeviceStatusLog.latency_ms),
                    func.sum(DeviceStatusLog.latency_ms),
                    func.sum(DeviceStatusLog.latency_ms * DeviceStatusLog.latency_ms),
                    func.max(DeviceStatusLog.latency_ms),
                    func.count(DeviceStatusLog.packet_loss),
                    func.sum(DeviceStatusLog.packet_loss),
                    func.sum(DeviceStatusLog.packet_loss * DeviceStatusLog.packet_loss),
                    func.max(DeviceStatusLog.packet_loss),
                    func.count(dev_down_expr),
                    func.sum(dev_down_expr),
                    func.sum(dev_down_expr * dev_down_expr),
                    func.max(dev_down_expr),
                )
                .filter(
                    DeviceStatusLog.device_id.in_(dev_ids),
                    DeviceStatusLog.timestamp >= cutoff_start,
                    DeviceStatusLog.timestamp < recent_cutoff,
                    dev_hour_expr.in_(needed_hours),
                )
                .group_by(DeviceStatusLog.device_id, dev_hour_expr, dev_date_expr, dev_dow_expr)
                .all()
            )

            buckets_by_dev: Dict[int, Dict[str, List[Dict[str, Any]]]] = {}
            for row in dev_rows:
                (
                    dev_id,
                    hr,
                    date_val,
                    dow,
                    c_cpu, s_cpu, sq_cpu, m_cpu,
                    c_mem, s_mem, sq_mem, m_mem,
                    c_lat, s_lat, sq_lat, m_lat,
                    c_loss, s_loss, sq_loss, m_loss,
                    c_down, s_down, sq_down, m_down,
                ) = row
                if hr is None or date_val is None:
                    continue
                d_str = str(date_val)
                wknd = int(dow or 0) in (0, 6)
                dev_map = buckets_by_dev.setdefault(
                    dev_id,
                    {"CPU": [], "Memory": [], "Latency": [], "Packet Loss": [], "Host Down": []},
                )
                for metric_key, cnt, sm, sq, pk in (
                    ("CPU", c_cpu, s_cpu, sq_cpu, m_cpu),
                    ("Memory", c_mem, s_mem, sq_mem, m_mem),
                    ("Latency", c_lat, s_lat, sq_lat, m_lat),
                    ("Packet Loss", c_loss, s_loss, sq_loss, m_loss),
                    ("Host Down", c_down, s_down, sq_down, m_down),
                ):
                    if cnt and cnt > 0:
                        dev_map[metric_key].append({
                            "hour": int(hr),
                            "date_str": d_str,
                            "is_weekend": wknd,
                            "count": int(cnt),
                            "sum_val": float(sm or 0.0),
                            "sum_sq": float(sq or 0.0),
                            "peak": float(pk or 0.0),
                        })

            for dev_id, metric_buckets in buckets_by_dev.items():
                empty_result["devices"][dev_id] = {}
                for metric_key, b_list in metric_buckets.items():
                    cur_agg = _aggregate_cyclic_buckets(b_list, exact_hours, is_weekend_now)
                    cur_win = exact_window_str
                    if cur_agg is None:
                        cur_agg = _aggregate_cyclic_buckets(b_list, current_hours, is_weekend_now)
                        cur_win = wide_window_str
                    nxt_agg = _aggregate_cyclic_buckets(b_list, next_hours, is_weekend_now)
                    if cur_agg is not None:
                        empty_result["devices"][dev_id][metric_key] = {
                            "current": cur_agg,
                            "next": nxt_agg,
                            "current_window": cur_win,
                            "next_window": next_window_str,
                        }
    except Exception as exc:
        logger.warning(f"Gagal membangun baseline siklik harian (fallback ke linear): {exc}")

    return empty_result


def _build_predictive_actions(
    *,
    target: str,
    metric: str,
    risk_level: str,
    cyclic_payload: Optional[Dict[str, Any]] = None,
    is_firewall: bool = False,
    dev_signals: Optional[Dict[str, Any]] = None,
    top_client: Optional[ApClientTelemetry] = None,
    wan_latest: Optional[WanStatusLog] = None,
) -> List[str]:
    """Menyusun rekomendasi solusi & tindakan manual (read-only) untuk tiap prediksi metrik dan risiko."""
    actions: List[str] = []
    cb = cyclic_payload or {}
    next_rush = bool(cb.get("next_rush_expected"))
    next_win = cb.get("next_window") or "1-2 jam ke depan"
    baseline_status = cb.get("baseline_status")

    if risk_level == "LOW" and not next_rush and baseline_status not in ("ANOMALY_ABOVE", "ELEVATED_ABOVE"):
        return [
            f"Pertahankan pemantauan polling 2 menit pada {target}; pastikan jadwal backup harian dan retensi log berjalan normal."
        ]

    if metric == "CPU":
        if is_firewall:
            actions.append(
                f"Audit session table serta Threat & Traffic log pada {target} (cek lonjakan sesi atau trafik aplikasi L7 dari top talker)."
            )
            actions.append(
                "Evaluasi security policy dengan inspeksi/logging berat dan siapkan pembatasan/QoS manual sebelum CPU menyentuh ambang 90%/95%."
            )
        else:
            actions.append(
                f"Periksa proses CPU tertinggi, potensi broadcast/multicast storm, atau perubahan topologi STP pada {target}."
            )
            actions.append(
                f"Tinjau port dengan lonjakan trafik/error di Device Detail {target} dan jadwalkan penyeimbangan beban VLAN secara manual bila tren terus naik."
            )
    elif metric == "Memory":
        if is_firewall:
            actions.append(
                f"Periksa jumlah session aktif dan buffer inspeksi pada {target}; tunda perubahan policy berat dan bersiap membatasi sesi klien yang berlebihan."
            )
        else:
            actions.append(
                f"Audit tabel ARP/MAC/FDB serta buffer paket pada {target}; jika memori terus menanjak mendekati 90%/95%, jadwalkan pemeriksaan proses atau reload terkendali di luar jam kerja."
            )
    elif metric == "Latency":
        dev_errs = dev_signals.get("total_err_delta", 0) if dev_signals else 0
        wan_util = _compute_wan_utilization(wan_latest)
        wan_lat = float(wan_latest.latency_ms or 0.0) if wan_latest else 0.0
        wan_gw_lat = float(wan_latest.gateway_latency_ms or 0.0) if wan_latest else 0.0

        if dev_errs > 0:
            actions.append(
                f"Cek fisik kabel UTP/patchcord, modul SFP, negosiasi speed/duplex, dan CRC error pada port {target} (DeltaErr={dev_errs})."
            )
        elif top_client and (wan_util >= 70.0 or (top_client.total_mbps or 0.0) >= 25.0):
            actions.append(
                f"Terapkan bandwidth limiting / QoS shaping manual di FW-PA220-1 untuk klien {top_client.hostname} ({top_client.client_ip}) / aplikasi {top_client.top_app} ({top_client.total_mbps or 0.0:.1f} Mbps)."
            )
        elif wan_latest and wan_lat > 15.0 and wan_gw_lat <= 8.0:
            actions.append(
                "Verifikasi modem/ONT Biznet (ethernet1/3) serta siapkan hasil traceroute/ping ke 1.1.1.1 untuk eskalasi ke NOC Biznet."
            )
        else:
            actions.append(
                f"Periksa utilisasi link uplink/trunk serta jalankan ping/traceroute bertahap ke {target} dan gateway untuk mengisolasi segmen LAN yang padat."
            )
    elif metric == "Packet Loss":
        actions.append(
            f"Periksa kondisi fisik kabel/patchcord, modul SFP, dan counter RX/TX error maupun TX drops pada interface {target}."
        )
        actions.append(
            "Bandingkan ping ke gateway lokal (192.168.18.1) vs 1.1.1.1 untuk memastikan sumber loss (LAN/switch vs upstream ISP Biznet), lalu siapkan jalur cadangan/failover manual bila loss terus naik."
        )
    elif metric == "Host Down":
        actions.append(
            f"Cek kestabilan pasokan daya/UPS, kabel uplink/trunk, dan interface manajemen pada {target} untuk mencegah outage atau flapping berulang."
        )
        actions.append(
            f"Bandingkan log sistem dan snapshot backup konfigurasi terbaru {target} untuk mendeteksi anomali port/reboot sebelum jendela waktu berikutnya."
        )

    if next_rush:
        actions.append(
            f"Antisipasi lonjakan pola historis pada {next_win}: tunda aktivitas berat (unduhan/backup manual non-kritis) dan siapkan pemantauan aktif atau pembatasan QoS sebelum jam sibuk dimulai."
        )
    elif baseline_status == "ANOMALY_ABOVE":
        actions.append(
            f"Lakukan pemeriksaan segera karena metrik {metric} pada {target} menyimpang jauh di atas pola jam normal (Z-score tinggi); verifikasi top klien/aplikasi L7 aktif saat ini."
        )

    return actions[:3]


def _build_metric_forecast(
    *,
    target: str,
    metric: str,
    unit: str,
    points: List[tuple],
    warn_threshold: float,
    crit_threshold: float,
    cap_max: Optional[float] = None,
    cyclic_info: Optional[Dict[str, Any]] = None,
    is_firewall: bool = False,
    dev_signals: Optional[Dict[str, Any]] = None,
    top_client: Optional[ApClientTelemetry] = None,
    wan_latest: Optional[WanStatusLog] = None,
) -> Optional[Dict[str, Any]]:
    """Mengevaluasi tren jangka pendek + baseline siklik jam-an untuk inferensi LLM."""
    if len(points) < 3:
        return None

    slope_per_min, current_val = _linear_slope_per_minute(points)
    projected_30m = current_val + (slope_per_min * 30.0)
    if cap_max is not None:
        projected_30m = min(cap_max, projected_30m)
    projected_30m = max(0.0, round(projected_30m, 1))

    eta_crit = _estimate_minutes_to_threshold(current_val, slope_per_min, crit_threshold)
    eta_warn = _estimate_minutes_to_threshold(current_val, slope_per_min, warn_threshold)

    risk_level = "LOW"
    if current_val >= crit_threshold or (eta_crit is not None and eta_crit <= 30) or projected_30m >= crit_threshold:
        risk_level = "HIGH"
    elif current_val >= warn_threshold or (eta_warn is not None and eta_warn <= 60) or (slope_per_min > 0.25 and projected_30m >= warn_threshold * 0.85):
        risk_level = "MEDIUM"

    eta_note = ""
    if eta_crit == 0:
        eta_note = f"sudah melewati ambang kritis ({crit_threshold}{unit})"
    elif eta_crit is not None:
        eta_note = f"estimasi tembus {crit_threshold}{unit} dalam ~{eta_crit} menit"
    elif eta_warn == 0:
        eta_note = f"sudah di atas ambang warning ({warn_threshold}{unit})"
    elif eta_warn is not None:
        eta_note = f"estimasi tembus {warn_threshold}{unit} dalam ~{eta_warn} menit"
    elif slope_per_min > 0.05:
        eta_note = f"tren naik (+{slope_per_min:.2f}{unit}/mnt), proyeksi +30m={projected_30m:.1f}{unit}"
    elif slope_per_min < -0.05:
        eta_note = f"tren menurun ({slope_per_min:.2f}{unit}/mnt)"
    else:
        eta_note = "tren stabil"

    if metric == "Host Down":
        down_samples = sum(1 for _, val in points if val >= 50.0)
        if down_samples >= 2 and current_val < 50.0:
            if risk_level == "LOW":
                risk_level = "MEDIUM"
            eta_note = f"terdeteksi flapping ({down_samples}/{len(points)} sampel DOWN terakhir)"

    cyclic_payload: Optional[Dict[str, Any]] = None
    cyclic_suffix = ""
    if cyclic_info and cyclic_info.get("current"):
        cur_base = cyclic_info["current"]
        nxt_base = cyclic_info.get("next")
        eff_std = max(float(cur_base["stddev"]), 3.0 if unit == "%" else 1.5)
        z_score = round((current_val - cur_base["avg"]) / eff_std, 2)
        delta_avg = round(current_val - cur_base["avg"], 1)

        if z_score >= 2.0 and delta_avg >= (8.0 if unit == "%" else 4.0):
            baseline_status = "ANOMALY_ABOVE"
            baseline_label = "anomali jauh di atas pola jam normal"
        elif z_score >= 1.5 and delta_avg >= (5.0 if unit == "%" else 2.5):
            baseline_status = "ELEVATED_ABOVE"
            baseline_label = "meningkat di atas pola jam normal"
        elif current_val >= warn_threshold * 0.75 and z_score < 1.2:
            baseline_status = "EXPECTED_PEAK_PATTERN"
            baseline_label = "sesuai pola jam sibuk harian"
        else:
            baseline_status = "NORMAL_PATTERN"
            baseline_label = "sesuai pola jam normal"

        if baseline_status == "ANOMALY_ABOVE" and risk_level == "LOW":
            risk_level = "MEDIUM"
        if (
            baseline_status == "ANOMALY_ABOVE"
            and slope_per_min > 0.1
            and projected_30m >= warn_threshold
            and risk_level == "MEDIUM"
        ):
            risk_level = "HIGH"

        next_rush_expected = False
        next_note = ""
        if nxt_base:
            next_jump = nxt_base["avg"] - cur_base["avg"]
            if (
                next_jump >= (8.0 if unit == "%" else 3.0)
                or nxt_base["avg"] >= warn_threshold * 0.85
                or nxt_base["p90"] >= warn_threshold
            ):
                next_rush_expected = True
                if nxt_base["avg"] >= warn_threshold and risk_level == "LOW":
                    risk_level = "MEDIUM"
            if next_rush_expected or abs(next_jump) >= 3.0:
                next_note = (
                    f" | Antisipasi 1-2j ({cyclic_info['next_window']}): "
                    f"avg_hist={nxt_base['avg']:.1f}{unit}, P90={nxt_base['p90']:.1f}{unit}, peak={nxt_base['peak']:.1f}{unit}"
                )

        cyclic_suffix = (
            f" | Baseline({cur_base['day_scope']}, {cur_base['days']}h, {cyclic_info['current_window']}): "
            f"avg={cur_base['avg']:.1f}±{cur_base['stddev']:.1f}{unit}, P90={cur_base['p90']:.1f}{unit}, "
            f"Z={z_score:+.2f}σ ({baseline_label}){next_note}"
        )

        cyclic_payload = {
            "days": cur_base["days"],
            "day_scope": cur_base["day_scope"],
            "current_window": cyclic_info["current_window"],
            "next_window": cyclic_info["next_window"],
            "avg": cur_base["avg"],
            "stddev": cur_base["stddev"],
            "p90": cur_base["p90"],
            "peak": cur_base["peak"],
            "z_score": z_score,
            "delta_from_avg": delta_avg,
            "baseline_status": baseline_status,
            "baseline_label": baseline_label,
            "next_avg": nxt_base["avg"] if nxt_base else None,
            "next_p90": nxt_base["p90"] if nxt_base else None,
            "next_peak": nxt_base["peak"] if nxt_base else None,
            "next_rush_expected": next_rush_expected,
        }

    recommended_actions = _build_predictive_actions(
        target=target,
        metric=metric,
        risk_level=risk_level,
        cyclic_payload=cyclic_payload,
        is_firewall=is_firewall,
        dev_signals=dev_signals,
        top_client=top_client,
        wan_latest=wan_latest,
    )

    return {
        "target": target,
        "metric": metric,
        "unit": unit,
        "samples": len(points),
        "current": round(current_val, 1),
        "slope_per_min": slope_per_min,
        "projected_30m": projected_30m,
        "eta_warn_min": eta_warn,
        "eta_crit_min": eta_crit,
        "risk_level": risk_level,
        "cyclic_baseline": cyclic_payload,
        "recommended_actions": recommended_actions,
        "summary": (
            f"{target} {metric}: terkini={current_val:.1f}{unit}, laju={slope_per_min:+.2f}{unit}/mnt, "
            f"proyeksi_30m={projected_30m:.1f}{unit} ({eta_note}){cyclic_suffix}"
        ),
    }


def build_predictive_context(
    devices: List[Device],
    device_logs_map: Dict[int, List[DeviceStatusLog]],
    session=None,
    reference_time: Optional[datetime] = None,
    lookback_days: int = CYCLIC_LOOKBACK_DAYS,
    wan_logs_asc: Optional[List[WanStatusLog]] = None,
    top_clients: Optional[List[ApClientTelemetry]] = None,
) -> Dict[str, Any]:
    """
    Menghitung proyeksi tren time-series perangkat (CPU, Memory, Latency, Packet Loss, Host Down)
    yang digabungkan dengan Baseline Siklik Jam-an (7-30 hari, hari kerja vs akhir pekan,
    Z-score, & antisipasi 1-2 jam) beserta solusi & tindakan manual pencegahan/mitigasi
    sebagai dasar terukur bagi DeepSeek LLM untuk melakukan Analisis Prediktif.
    Jika histori < 2 hari, otomatis fallback ke regresi linear jangka pendek.
    """
    signals: List[Dict[str, Any]] = []
    sample_devices_ready = 0
    ref_now = reference_time or datetime.now()
    top_client = top_clients[0] if top_clients else None
    wan_latest = wan_logs_asc[-1] if wan_logs_asc else None

    cyclic_map = _query_cyclic_baselines(
        session=session,
        devices=devices,
        ref_now=ref_now,
        lookback_days=lookback_days,
    )
    cyclic_devices_ready = 0

    for dev in devices:
        logs = device_logs_map.get(dev.device_id, [])
        if len(logs) >= 3:
            sample_devices_ready += 1
        else:
            continue

        dev_cyclic = cyclic_map["devices"].get(dev.device_id, {})
        if dev_cyclic:
            cyclic_devices_ready += 1

        is_firewall = bool("palo" in (dev.vendor or "").lower() or "fw-" in (dev.name or "").lower())
        dev_signals = _summarize_device_signals(dev, logs)

        cpu_pts = [(x.timestamp, float(x.cpu_usage or 0.0)) for x in logs]
        mem_pts = [(x.timestamp, float(x.mem_usage or 0.0)) for x in logs]
        lat_pts = [(x.timestamp, float(x.latency_ms or 0.0)) for x in logs]
        loss_pts = [(x.timestamp, float(x.packet_loss or 0.0)) for x in logs]
        down_pts = [(x.timestamp, 100.0 if (x.status or "").upper() == "DOWN" else 0.0) for x in logs]

        for fc in (
            _build_metric_forecast(
                target=dev.name,
                metric="CPU",
                unit="%",
                points=cpu_pts,
                warn_threshold=80.0,
                crit_threshold=90.0,
                cap_max=100.0,
                cyclic_info=dev_cyclic.get("CPU"),
                is_firewall=is_firewall,
                dev_signals=dev_signals,
                top_client=top_client,
                wan_latest=wan_latest,
            ),
            _build_metric_forecast(
                target=dev.name,
                metric="Memory",
                unit="%",
                points=mem_pts,
                warn_threshold=85.0,
                crit_threshold=90.0,
                cap_max=100.0,
                cyclic_info=dev_cyclic.get("Memory"),
                is_firewall=is_firewall,
                dev_signals=dev_signals,
                top_client=top_client,
                wan_latest=wan_latest,
            ),
            _build_metric_forecast(
                target=dev.name,
                metric="Latency",
                unit="ms",
                points=lat_pts,
                warn_threshold=4.0,
                crit_threshold=25.0,
                cyclic_info=dev_cyclic.get("Latency"),
                is_firewall=is_firewall,
                dev_signals=dev_signals,
                top_client=top_client,
                wan_latest=wan_latest,
            ),
            _build_metric_forecast(
                target=dev.name,
                metric="Packet Loss",
                unit="%",
                points=loss_pts,
                warn_threshold=2.0,
                crit_threshold=15.0,
                cap_max=100.0,
                cyclic_info=dev_cyclic.get("Packet Loss"),
                is_firewall=is_firewall,
                dev_signals=dev_signals,
                top_client=top_client,
                wan_latest=wan_latest,
            ),
            _build_metric_forecast(
                target=dev.name,
                metric="Host Down",
                unit="%",
                points=down_pts,
                warn_threshold=20.0,
                crit_threshold=50.0,
                cap_max=100.0,
                cyclic_info=dev_cyclic.get("Host Down"),
                is_firewall=is_firewall,
                dev_signals=dev_signals,
                top_client=top_client,
                wan_latest=wan_latest,
            ),
        ):
            if fc:
                signals.append(fc)

    cyclic_baseline_ready = cyclic_devices_ready > 0

    def _signal_sort_key(sig: Dict[str, Any]) -> tuple:
        risk_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        cb = sig.get("cyclic_baseline") or {}
        z_abs = abs(float(cb.get("z_score") or 0.0))
        return (risk_rank.get(sig["risk_level"], 3), -z_abs, -abs(sig["slope_per_min"]))

    signals.sort(key=_signal_sort_key)
    high_risk_count = sum(1 for s in signals if s["risk_level"] == "HIGH")
    medium_risk_count = sum(1 for s in signals if s["risk_level"] == "MEDIUM")

    mode_note = (
        f"Mode: Hybrid (Regresi Linear Jangka Pendek + Baseline Siklik Jam-an {lookback_days} Hari, "
        f"window={cyclic_map['current_window']}, antisipasi={cyclic_map['next_window']})"
        if cyclic_baseline_ready
        else "Mode: Fallback Regresi Linear Jangka Pendek (histori multi-hari < 2 hari untuk baseline siklik)"
    )

    if signals:
        lines: List[str] = []
        has_actionable_signal = False
        for s in signals[:8]:
            lines.append(f"- [{s['risk_level']}] {s['summary']}")
            cb = s.get("cyclic_baseline") or {}
            needs_action = (
                s["risk_level"] in ("HIGH", "MEDIUM")
                or bool(cb.get("next_rush_expected"))
                or cb.get("baseline_status") in ("ANOMALY_ABOVE", "ELEVATED_ABOVE")
            )
            if needs_action and s.get("recommended_actions"):
                has_actionable_signal = True
                lines.append(f"  Solusi/Tindakan(ReadOnly): {' | '.join(s['recommended_actions'])}")

        if not has_actionable_signal:
            lines.append(
                "- TindakanPreventifUmum(ReadOnly): Semua tren terpantau stabil (risiko LOW). "
                "Pertahankan pemantauan polling 2 menit, verifikasi kelengkapan backup harian 02:00 WIB, "
                "dan tinjau Top 10 Clients/App L7 sebelum memasuki jam kerja/sibuk berikutnya."
            )

        block = (
            "[6A. ANALISIS PREDIKTIF (PROYEKSI TREN TIME-SERIES UNTUK INFERENSI LLM)]\n"
            f"{mode_note}\n"
            + "\n".join(lines)
        )
    else:
        block = (
            "[6A. ANALISIS PREDIKTIF (PROYEKSI TREN TIME-SERIES UNTUK INFERENSI LLM)]\n"
            "Belum cukup sampel historis perangkat (>=3 sampel per perangkat) untuk proyeksi slope; "
            "LLM harus menyatakan keterbatasan sampel secara eksplisit jika diminta prediksi, "
            "dan tetap berikan tindakan preventif manual berbasis snapshot terkini (cek backup harian, "
            "status port/WAN Biznet, dan biarkan collector mengumpulkan >=3 siklus polling)."
        )

    return {
        "sample_devices_ready": sample_devices_ready,
        "cyclic_baseline_ready": cyclic_baseline_ready,
        "cyclic_devices_ready": cyclic_devices_ready,
        "cyclic_lookback_days": lookback_days,
        "high_risk_count": high_risk_count,
        "medium_risk_count": medium_risk_count,
        "signals": signals[:8],
        "context_block": block,
    }


def _summarize_device_signals(
    dev: Device,
    logs_asc: List[DeviceStatusLog],
) -> Dict[str, Any]:
    """Mengekstrak sinyal kesehatan perangkat dari status terkini dan 16 sampel log."""
    rx_err_delta = ((logs_asc[-1].rx_errors or 0) - (logs_asc[0].rx_errors or 0)) if logs_asc else 0
    tx_err_delta = ((logs_asc[-1].tx_errors or 0) - (logs_asc[0].tx_errors or 0)) if logs_asc else 0
    tx_drop_delta = ((logs_asc[-1].tx_drops or 0) - (logs_asc[0].tx_drops or 0)) if logs_asc else 0
    latest = logs_asc[-1] if logs_asc else None
    cpu_delta = ((logs_asc[-1].cpu_usage or 0.0) - (logs_asc[0].cpu_usage or 0.0)) if len(logs_asc) >= 2 else 0.0
    lat_delta = ((logs_asc[-1].latency_ms or 0.0) - (logs_asc[0].latency_ms or 0.0)) if len(logs_asc) >= 2 else 0.0
    return {
        "cpu": float(dev.cpu_usage or 0.0),
        "mem": float(dev.mem_usage or 0.0),
        "latency": float(dev.latency_ms or 0.0),
        "loss": float(dev.packet_loss or 0.0),
        "status": (dev.status or "UNKNOWN").upper(),
        "rx_err_delta": rx_err_delta,
        "tx_err_delta": tx_err_delta,
        "tx_drop_delta": tx_drop_delta,
        "total_err_delta": max(0, rx_err_delta) + max(0, tx_err_delta) + max(0, tx_drop_delta),
        "cpu_delta": cpu_delta,
        "lat_delta": lat_delta,
        "latest_traffic_mbps": float(latest.traffic_mbps or 0.0) if latest else 0.0,
        "packet_buffers": float(latest.packet_buffers or 0.0) if latest else 0.0,
        "message_buffers": float(latest.message_buffers or 0.0) if latest else 0.0,
    }


def _compute_wan_utilization(wan_latest: Optional[WanStatusLog]) -> float:
    """Menghitung persentase utilisasi WAN terhadap BIZNET_CAPACITY_MBPS."""
    if not wan_latest:
        return 0.0
    try:
        capacity = float(os.getenv("BIZNET_CAPACITY_MBPS", "100.0"))
    except ValueError:
        capacity = 100.0
    tot = float(
        wan_latest.total_mbps
        if wan_latest.total_mbps is not None
        else ((wan_latest.download_mbps or 0.0) + (wan_latest.upload_mbps or 0.0))
    )
    return round(min(100.0, (tot / max(1.0, capacity)) * 100.0), 1)


def _diagnose_issue_record(
    *,
    issue_id: str,
    source_type: str,
    target: str,
    device_ip: str,
    severity: str,
    issue_type: str,
    symptom: str,
    dev: Optional[Device],
    dev_signals: Optional[Dict[str, Any]],
    wan_latest: Optional[WanStatusLog],
    wan_err_delta: int,
    top_clients: List[ApClientTelemetry],
    prompt_lower: str,
) -> Dict[str, Any]:
    """Mengkorelasikan gejala issue dengan telemetri nyata untuk menentukan penyebab dan rekomendasi adaptif."""
    top_client = top_clients[0] if top_clients else None
    high_session_client = max(top_clients, key=lambda c: c.sessions or 0, default=None)
    wan_util = _compute_wan_utilization(wan_latest)
    wan_lat = float(wan_latest.latency_ms or 0.0) if wan_latest else 0.0
    wan_gw_lat = float(wan_latest.gateway_latency_ms or 0.0) if wan_latest else 0.0
    wan_loss = float(wan_latest.packet_loss or 0.0) if wan_latest else 0.0
    is_security_prompt = any(
        kw in prompt_lower
        for kw in ("keamanan", "security", "ancaman", "threat", "serangan", "ddos", "scan", "mencurigakan", "blokir")
    )
    itype = (issue_type or "").upper()
    is_firewall = bool(dev and ("palo" in (dev.vendor or "").lower() or "fw-" in (dev.name or "").lower()))

    evidence: List[str] = []
    recommendations: List[str] = []
    cause_category = "GENERAL_PERFORMANCE"
    probable_cause = "Anomali metrik terdeteksi; perlu korelasi lanjutan pada perangkat dan link terkait."

    if "DOWN" in itype or (dev_signals and dev_signals["status"] == "DOWN"):
        cause_category = "DEVICE_UNREACHABLE"
        probable_cause = (
            f"Perangkat {target} ({device_ip}) tidak merespons ICMP/SNMP "
            f"(indikasi putus daya, gangguan link uplink/trunk, atau interface manajemen down)."
        )
        evidence.append(f"Status perangkat={dev_signals['status'] if dev_signals else 'DOWN'}")
        if wan_latest and (wan_latest.status or "").upper() != "UP":
            evidence.append(f"WAN {wan_latest.interface_name}={wan_latest.status}")
        recommendations = [
            f"Verifikasi status fisik daya/LED dan kabel uplink menuju {target} ({device_ip}).",
            "Uji ping/traceroute bertahap dari hop terdekat atau switch core untuk memastikan apakah titik putus berada di port uplink atau perangkatnya.",
            f"Bandingkan konfigurasi terakhir di menu Backups untuk {target} guna memastikan tidak ada perubahan ACL/VLAN/interface manajemen sebelum outage.",
        ]
    elif (
        itype in {"HIGH_LATENCY", "PACKET_LOSS", "WAN_DEGRADATION", "SLOW_NETWORK"}
        or "LATENCY" in itype
        or "LOSS" in itype
        or "WAN" in itype
    ):
        dev_errs = dev_signals["total_err_delta"] if dev_signals else 0
        if dev_errs > 0 or wan_err_delta > 0:
            cause_category = "PHYSICAL_INTERFACE_ERROR"
            probable_cause = (
                f"Terjadi peningkatan error/drop interface (DeltaErr perangkat={dev_errs}, WAN={wan_err_delta}), "
                "yang mengindikasikan gangguan lapisan fisik (kabel/SFP/port CRC) atau kemacetan antrean egress port."
            )
            if dev_errs > 0 and dev_signals:
                evidence.append(
                    f"DeltaErr {target}: RX={dev_signals['rx_err_delta']}, TX={dev_signals['tx_err_delta']}, Drops={dev_signals['tx_drop_delta']}"
                )
            if wan_err_delta > 0:
                evidence.append(
                    f"DeltaErr WAN {wan_latest.interface_name if wan_latest else 'ethernet1/3'}={wan_err_delta}"
                )
            recommendations = [
                f"Periksa kondisi fisik kabel UTP/patchcord dan modul SFP pada port yang mencatat error/drop di {target} (bukan sekadar limit bandwidth).",
                "Validasi negosiasi speed/duplex serta CRC error counter di halaman Device Detail port terkait untuk mendeteksi link flapping atau port rusak.",
                "Jika error terjadi di link uplink, uji penggantian patchcord atau pindahkan sementara ke port cadangan untuk konfirmasi isolasi fisik.",
            ]
        elif top_client and (wan_util >= 70.0 or (top_client.total_mbps or 0.0) >= 25.0):
            cause_category = "BANDWIDTH_SATURATION_CLIENT"
            probable_cause = (
                f"Kemacetan bandwidth dipicu konsumsi tinggi dari klien {top_client.hostname} ({top_client.client_ip}) "
                f"pada aplikasi {top_client.top_app} sebesar {top_client.total_mbps or 0.0:.2f} Mbps "
                f"(utilisasi WAN={wan_util:.1f}%)."
            )
            evidence.append(
                f"TopClient={top_client.hostname} ({top_client.client_ip}, AP={top_client.ap_name}, App={top_client.top_app}, {top_client.total_mbps or 0.0:.2f} Mbps)"
            )
            if wan_latest:
                evidence.append(f"WAN Util={wan_util:.1f}%, Latency={wan_lat:.1f}ms, GW_Latency={wan_gw_lat:.1f}ms")
            recommendations = [
                f"Terapkan bandwidth limiting / QoS shaping secara manual pada FW-PA220-1 untuk IP {top_client.client_ip} atau kategori aplikasi `{top_client.top_app}`.",
                f"Verifikasi aktivitas pengguna pada {top_client.hostname} ({top_client.ap_name}) dan pastikan tidak ada sinkronisasi/unduhan masif di jam kerja.",
                "Pertimbangkan prioritas antrean QoS untuk trafik bisnis kritis agar tidak terganggu lonjakan aplikasi non-esensial.",
            ]
        elif wan_latest and wan_lat > 15.0 and wan_gw_lat <= 8.0:
            cause_category = "ISP_UPSTREAM_DEGRADATION"
            probable_cause = (
                f"Latensi ke gateway lokal masih normal ({wan_gw_lat:.1f} ms), sedangkan latensi internet/DNS 1.1.1.1 "
                f"tinggi ({wan_lat:.1f} ms, Loss={wan_loss:.1f}%), mengindikasikan bottleneck atau gangguan di sisi upstream ISP Biznet."
            )
            evidence.append(
                f"Ping Internet 1.1.1.1={wan_lat:.1f}ms vs Gateway 192.168.18.1={wan_gw_lat:.1f}ms (Loss={wan_loss:.1f}%)"
            )
            recommendations = [
                "Lakukan verifikasi modem/ONT ISP Biznet pada interface `ethernet1/3` dan jalankan Speedtest / traceroute ke 1.1.1.1 untuk memastikan hop sumber latensi.",
                "Laporkan bukti timestamp, nilai latency, dan packet loss ke NOC Biznet untuk pengecekan jalur upstream (bukan mengubah config switch internal).",
                "Jika gangguan upstream berulang, aktifkan/siapkan jalur failover sementara secara manual sesuai SOP failover kantor.",
            ]
        else:
            cause_category = "LOCAL_CONGESTION_OR_ROUTING"
            probable_cause = (
                f"Latensi/loss terdeteksi pada jalur lokal menuju {target} "
                f"(DevLatency={dev_signals['latency'] if dev_signals else 0.0:.1f}ms, GW_Latency={wan_gw_lat:.1f}ms) tanpa lonjakan error fisik yang dominan."
            )
            if dev_signals:
                evidence.append(
                    f"Latency={dev_signals['latency']:.1f}ms, Loss={dev_signals['loss']:.1f}%, DeltaLat={dev_signals['lat_delta']:+.1f}ms"
                )
            recommendations = [
                f"Periksa utilisasi port trunk, tabel ARP/FDB, dan potensi broadcast storm atau loop STP pada {target}.",
                "Jalankan ping/traceroute dari dashboard ke gateway dan masing-masing switch untuk mengisolasi segmen LAN dengan lonjakan RTT tertinggi.",
            ]
    elif "CPU" in itype or "MEM" in itype or "OVERLOAD" in itype:
        if is_firewall and (is_security_prompt or (high_session_client and (high_session_client.sessions or 0) >= 30)):
            cause_category = "SECURITY_SESSION_OVERLOAD"
            sess_info = (
                f"klien {high_session_client.hostname} ({high_session_client.client_ip}) memiliki {high_session_client.sessions or 0} sessions "
                f"pada aplikasi {high_session_client.top_app}"
                if high_session_client
                else "beban inspeksi session L7 meningkat"
            )
            probable_cause = (
                f"Beban CPU/Memory tinggi pada firewall {target} berkorelasi dengan tingginya jumlah session aktif / inspeksi keamanan ({sess_info})."
            )
            if dev_signals:
                evidence.append(
                    f"CPU={dev_signals['cpu']:.1f}%, MEM={dev_signals['mem']:.1f}%, Traffic={dev_signals['latest_traffic_mbps']:.1f}Mbps"
                )
            if high_session_client:
                evidence.append(
                    f"HighSessionClient={high_session_client.hostname} ({high_session_client.client_ip}, Sessions={high_session_client.sessions or 0}, App={high_session_client.top_app})"
                )
            recommendations = [
                f"Audit session table serta Threat & Traffic log di `FW-PA220-1` (fokus pada IP {high_session_client.client_ip if high_session_client else 'top talker'}) untuk memastikan bukan port scanning, DDoS, atau malware beacon.",
                "Periksa security policy yang memakai logging/decryption/inspection berat per sesi dan pastikan tidak ada rule 'any-any' yang terlalu longgar.",
                "Jika terbukti aktivitas mencurigakan, lakukan isolasi atau blokir IP klien terkait secara manual pada firewall.",
            ]
        else:
            cause_category = "RESOURCE_OVERLOAD"
            probable_cause = (
                f"Pemanfaatan CPU/Memory pada {target} meningkat "
                f"(CPU={dev_signals['cpu'] if dev_signals else 0.0:.1f}%, MEM={dev_signals['mem'] if dev_signals else 0.0:.1f}%, "
                f"DeltaCPU={dev_signals['cpu_delta'] if dev_signals else 0.0:+.1f}%), mengindikasikan proses kontrol/forwarding padat atau buffer tertekan."
            )
            if dev_signals:
                evidence.append(
                    f"CPU={dev_signals['cpu']:.1f}% ({dev_signals['cpu_delta']:+.1f}%), MEM={dev_signals['mem']:.1f}%, "
                    f"PktBuf={dev_signals['packet_buffers']:.1f}%, MsgBuf={dev_signals['message_buffers']:.1f}%"
                )
            recommendations = [
                f"Periksa proses CPU tertinggi dan indikasi broadcast/multicast storm atau topology change (STP) pada {target}.",
                "Evaluasi interval polling/logging dan trafik multicast/ARP agar beban control-plane kembali stabil.",
                "Jika tren CPU/Memory terus menanjak mendekati 95%, jadwalkan audit konfigurasi & pemisahan beban VLAN secara manual.",
            ]
    elif is_security_prompt or itype == "SECURITY_AUDIT":
        cause_category = "SECURITY_TRAFFIC_REVIEW"
        probable_cause = (
            f"Evaluasi keamanan terfokus pada {target}: memeriksa korelasi session firewall, aplikasi L7 dominan, dan integritas alert/insiden."
        )
        if high_session_client:
            evidence.append(
                f"TopSessionClient={high_session_client.hostname} ({high_session_client.client_ip}, Sessions={high_session_client.sessions or 0}, App={high_session_client.top_app}, {high_session_client.total_mbps or 0.0:.2f}Mbps)"
            )
        if dev_signals:
            evidence.append(
                f"{target}: CPU={dev_signals['cpu']:.1f}%, Loss={dev_signals['loss']:.1f}%, DeltaErr={dev_signals['total_err_delta']}"
            )
        recommendations = [
            "Audit log Threat, Traffic, dan System pada backup harian `FW-PA220-1` serta dashboard PAN-OS untuk mendeteksi koneksi ke port/aplikasi tidak dikenal.",
            f"Tinjau aktivitas klien dengan session/bandwidth tertinggi ({high_session_client.client_ip if high_session_client else 'cek Top 10 Clients'}) dan pastikan sesuai kebijakan akses perusahaan.",
            "Pastikan policy firewall menerapkan prinsip least-privilege dan blokir aplikasi berisiko secara manual jika ditemukan penyalahgunaan.",
        ]
    else:
        cause_category = "CLIENT_TRAFFIC_ANOMALY" if source_type == "client" else "GENERAL_DIAGNOSIS"
        probable_cause = (
            f"Issue pada {target} ({symptom}) perlu ditinjau berdasarkan korelasi metrik perangkat, WAN, dan klien L7 aktif."
        )
        if dev_signals:
            evidence.append(
                f"CPU={dev_signals['cpu']:.1f}%, MEM={dev_signals['mem']:.1f}%, Latency={dev_signals['latency']:.1f}ms, DeltaErr={dev_signals['total_err_delta']}"
            )
        if top_client:
            evidence.append(
                f"TopClient={top_client.hostname} ({top_client.client_ip}, App={top_client.top_app}, {top_client.total_mbps or 0.0:.2f}Mbps)"
            )
        recommendations = [
            f"Tinjau tren 16 sampel terakhir pada {target} beserta port error dan top client di dashboard untuk memverifikasi apakah gejala berasal dari bandwidth, fisik port, atau beban proses.",
            "Terapkan mitigasi manual (read-only advisory) yang sesuai setelah memastikan indikator dominan di Device Detail atau Alerts.",
        ]

    return {
        "id": issue_id,
        "source_type": source_type,
        "target": target,
        "device_ip": device_ip,
        "severity": (severity or "WARNING").upper(),
        "issue_type": itype or "ISSUE",
        "symptom": symptom,
        "cause_category": cause_category,
        "probable_cause": probable_cause,
        "evidence": evidence,
        "recommendations": recommendations,
    }


def analyze_active_issues_context(
    devices: List[Device],
    device_logs_map: Dict[int, List[DeviceStatusLog]],
    wan_logs_asc: List[WanStatusLog],
    active_alerts: List[Alert],
    top_clients: List[ApClientTelemetry],
    user_prompt: str = "",
    issue_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Menganalisis seluruh alert aktif, kondisi perangkat/WAN terdegradasi, atau fokus issue operator,
    lalu menghasilkan penyebab terkorelasi dan rekomendasi manual adaptif per penyebab.
    """
    prompt_lower = (user_prompt or "").lower()
    dev_by_id = {d.device_id: d for d in devices}
    dev_by_name = {(d.name or "").lower(): d for d in devices if d.name}
    signals_by_id = {d.device_id: _summarize_device_signals(d, device_logs_map.get(d.device_id, [])) for d in devices}

    wan_latest = wan_logs_asc[-1] if wan_logs_asc else None
    wan_err_delta = 0
    if len(wan_logs_asc) >= 2:
        wan_err_delta = max(0, (wan_latest.rx_errors or 0) - (wan_logs_asc[0].rx_errors or 0)) + max(
            0, (wan_latest.tx_errors or 0) - (wan_logs_asc[0].tx_errors or 0)
        )

    issues: List[Dict[str, Any]] = []
    seen_keys = set()

    focus_block = ""
    if isinstance(issue_context, dict) and issue_context:
        ctx_type = str(issue_context.get("source_type") or issue_context.get("type") or "issue").strip()
        ctx_target = str(
            issue_context.get("device_name")
            or issue_context.get("target")
            or issue_context.get("hostname")
            or "Jaringan AGIVA"
        ).strip()
        ctx_ip = str(
            issue_context.get("device_ip") or issue_context.get("ip") or issue_context.get("client_ip") or "-"
        ).strip()
        ctx_sev = str(issue_context.get("severity") or "WARNING").upper()
        ctx_itype = str(issue_context.get("issue_type") or issue_context.get("alert_type") or ctx_type).upper()
        ctx_msg = str(
            issue_context.get("message") or issue_context.get("symptom") or user_prompt or "Investigasi issue operator"
        ).strip()

        matched_dev = dev_by_name.get(ctx_target.lower())
        if not matched_dev and ctx_ip != "-":
            matched_dev = next((d for d in devices if d.ip_address == ctx_ip), None)
        if not matched_dev and ctx_type.lower() == "wan":
            matched_dev = next(
                (d for d in devices if "fw-" in (d.name or "").lower() or "palo" in (d.vendor or "").lower()),
                None,
            )

        rec = _diagnose_issue_record(
            issue_id=f"focus-{issue_context.get('alert_id') or ctx_target}",
            source_type=ctx_type,
            target=ctx_target,
            device_ip=ctx_ip,
            severity=ctx_sev,
            issue_type=ctx_itype,
            symptom=ctx_msg,
            dev=matched_dev,
            dev_signals=signals_by_id.get(matched_dev.device_id) if matched_dev else None,
            wan_latest=wan_latest,
            wan_err_delta=wan_err_delta,
            top_clients=top_clients,
            prompt_lower=prompt_lower,
        )
        issues.append(rec)
        seen_keys.add((ctx_target.lower(), ctx_itype))
        focus_block = (
            "[FOKUS ISSUE OPERATOR]\n"
            f"- Sumber={ctx_type} | Target={ctx_target} ({ctx_ip}) | Severity={ctx_sev} | Tipe={ctx_itype}\n"
            f"- Gejala={ctx_msg}\n\n"
        )

    for alert in active_alerts:
        dev = dev_by_id.get(alert.device_id)
        target = dev.name if dev else f"Device#{alert.device_id}"
        ip_addr = dev.ip_address if dev else "-"
        atype = (alert.type or "ALERT").upper()
        if (target.lower(), atype) in seen_keys:
            continue
        seen_keys.add((target.lower(), atype))
        issues.append(
            _diagnose_issue_record(
                issue_id=f"alert-{alert.alert_id}",
                source_type="alert",
                target=target,
                device_ip=ip_addr,
                severity=alert.severity or "WARNING",
                issue_type=atype,
                symptom=alert.message or f"Alert {atype} pada {target}",
                dev=dev,
                dev_signals=signals_by_id.get(dev.device_id) if dev else None,
                wan_latest=wan_latest,
                wan_err_delta=wan_err_delta,
                top_clients=top_clients,
                prompt_lower=prompt_lower,
            )
        )

    for dev in devices:
        sig = signals_by_id[dev.device_id]
        inferred_type = None
        symptom = ""
        sev = "WARNING"
        if sig["status"] == "DOWN":
            inferred_type = "HOST_DOWN"
            sev = "CRITICAL"
            symptom = f"Perangkat {dev.name} berstatus DOWN"
        elif sig["total_err_delta"] > 0:
            inferred_type = "HIGH_LATENCY"
            symptom = f"Peningkatan error/drop interface pada {dev.name} (DeltaErr={sig['total_err_delta']})"
        elif sig["cpu"] >= 80.0 or sig["mem"] >= 85.0:
            inferred_type = "CPU_OVERLOAD" if sig["cpu"] >= 80.0 else "MEMORY_OVERLOAD"
            sev = "CRITICAL" if (sig["cpu"] >= 95.0 or sig["mem"] >= 95.0) else "WARNING"
            symptom = f"Utilisasi tinggi pada {dev.name} (CPU={sig['cpu']:.1f}%, MEM={sig['mem']:.1f}%)"
        elif sig["loss"] > 0.0 or sig["latency"] > 15.0:
            inferred_type = "PACKET_LOSS" if sig["loss"] > 0.0 else "HIGH_LATENCY"
            symptom = f"Degradasi link pada {dev.name} (Latency={sig['latency']:.1f}ms, Loss={sig['loss']:.1f}%)"

        if inferred_type and (dev.name.lower(), inferred_type) not in seen_keys:
            seen_keys.add((dev.name.lower(), inferred_type))
            issues.append(
                _diagnose_issue_record(
                    issue_id=f"dev-{dev.device_id}-{inferred_type.lower()}",
                    source_type="device",
                    target=dev.name,
                    device_ip=dev.ip_address or "-",
                    severity=sev,
                    issue_type=inferred_type,
                    symptom=symptom,
                    dev=dev,
                    dev_signals=sig,
                    wan_latest=wan_latest,
                    wan_err_delta=wan_err_delta,
                    top_clients=top_clients,
                    prompt_lower=prompt_lower,
                )
            )

    if wan_latest:
        wan_util = _compute_wan_utilization(wan_latest)
        wan_lat = float(wan_latest.latency_ms or 0.0)
        wan_loss = float(wan_latest.packet_loss or 0.0)
        if (
            (wan_latest.status or "").upper() != "UP"
            or wan_util >= 70.0
            or wan_lat > 15.0
            or wan_loss > 0.0
            or wan_err_delta > 0
        ) and ("wan biznet", "WAN_DEGRADATION") not in seen_keys:
            fw_dev = next(
                (d for d in devices if "fw-" in (d.name or "").lower() or "palo" in (d.vendor or "").lower()),
                None,
            )
            issues.append(
                _diagnose_issue_record(
                    issue_id="wan-biznet",
                    source_type="wan",
                    target=f"WAN {wan_latest.provider} ({wan_latest.interface_name})",
                    device_ip=fw_dev.ip_address if fw_dev else os.getenv("WAN_IP_LABEL", "192.168.18.226"),
                    severity="CRITICAL" if (wan_latest.status or "").upper() != "UP" or wan_loss >= 25.0 else "WARNING",
                    issue_type="WAN_DEGRADATION",
                    symptom=(
                        f"Status={wan_latest.status}, Util={wan_util:.1f}%, Latency={wan_lat:.1f}ms, "
                        f"GW_Latency={float(wan_latest.gateway_latency_ms or 0.0):.1f}ms, Loss={wan_loss:.1f}%"
                    ),
                    dev=fw_dev,
                    dev_signals=signals_by_id.get(fw_dev.device_id) if fw_dev else None,
                    wan_latest=wan_latest,
                    wan_err_delta=wan_err_delta,
                    top_clients=top_clients,
                    prompt_lower=prompt_lower,
                )
            )

    if issues:
        lines: List[str] = []
        for idx, item in enumerate(issues[:6], start=1):
            ev_txt = "; ".join(item["evidence"]) if item["evidence"] else "Lihat metrik [1]–[6]"
            rec_txt = " | ".join(item["recommendations"])
            lines.append(
                f"{idx}. [{item['severity']}] {item['target']} ({item['device_ip']}) — Tipe={item['issue_type']} | KategoriPenyebab={item['cause_category']}\n"
                f"   Gejala: {item['symptom']}\n"
                f"   BuktiTerkorelasi: {ev_txt}\n"
                f"   PenyebabTerkorelasi: {item['probable_cause']}\n"
                f"   RekomendasiAdaptif(ReadOnly): {rec_txt}"
            )
        block = f"{focus_block}[6B. ANALISIS KORELASI ISSUE & REKOMENDASI ADAPTIF PER PENYEBAB]\n" + "\n".join(lines)
    else:
        block = (
            f"{focus_block}[6B. ANALISIS KORELASI ISSUE & REKOMENDASI ADAPTIF PER PENYEBAB]\n"
            "Tidak ada alert aktif maupun anomali metrik terdegradasi pada snapshot saat ini (semua perangkat & WAN dalam batas normal). "
            "Jika user menanyakan optimasi preventif atau keamanan, gunakan tren [2], klien/app [6], dan backup firewall untuk memberi saran pemeliharaan read-only."
        )

    return {
        "issue_count": len(issues),
        "issues": issues[:6],
        "context_block": block,
    }


def build_telemetry_context(
    user_prompt: str = "",
    session_override=None,
    run_live_probes: bool = False,
    issue_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Mengambil snapshot telemetri nyata dari database untuk disuntikkan ke prompt DeepSeek,
    dan (jika run_live_probes=True) menjalankan live read-only testing terhadap perangkat/WAN/rule engine.
    """
    close_session = session_override is None
    session = session_override if session_override is not None else db_session()
    now = datetime.now()
    prompt_lower = (user_prompt or "").lower()

    try:
        devices = session.query(Device).order_by(Device.device_id.asc()).all()
        active_alerts = (
            session.query(Alert)
            .filter(Alert.resolved_at.is_(None))
            .order_by(Alert.triggered_at.desc())
            .limit(20)
            .all()
        )
        recent_incidents = (
            session.query(IncidentLog)
            .order_by(IncidentLog.started_at.desc())
            .limit(10)
            .all()
        )
        recent_backups = (
            session.query(BackupHistory)
            .order_by(BackupHistory.timestamp.desc())
            .limit(12)
            .all()
        )
        wan_logs = (
            session.query(WanStatusLog)
            .order_by(WanStatusLog.timestamp.desc())
            .limit(24)
            .all()
        )
        wan_logs_asc = list(reversed(wan_logs))

        top_clients = (
            session.query(ApClientTelemetry)
            .order_by(ApClientTelemetry.total_mbps.desc())
            .limit(10)
            .all()
        )

        scopes = detect_test_scopes(user_prompt, devices)

        device_lines: List[str] = []
        trend_lines: List[str] = []
        device_logs_map: Dict[int, List[DeviceStatusLog]] = {}
        up_count = 0
        down_count = 0

        for dev in devices:
            status_upper = (dev.status or "UNKNOWN").upper()
            if status_upper == "UP":
                up_count += 1
            else:
                down_count += 1

            polled_str = dev.last_polled.strftime("%Y-%m-%d %H:%M:%S") if dev.last_polled else "-"
            device_lines.append(
                f"- {dev.name} (ID={dev.device_id}, IP={dev.ip_address}, Vendor={dev.vendor}, Site={dev.site}): "
                f"Status={status_upper}, CPU={dev.cpu_usage or 0.0:.1f}%, MEM={dev.mem_usage or 0.0:.1f}%, "
                f"Latency={dev.latency_ms or 0.0:.1f}ms, Loss={dev.packet_loss or 0.0:.1f}%, "
                f"Uptime={dev.uptime or '-'}, LastPolled={polled_str}"
            )

            dev_logs = (
                session.query(DeviceStatusLog)
                .filter(DeviceStatusLog.device_id == dev.device_id)
                .order_by(DeviceStatusLog.timestamp.desc())
                .limit(16)
                .all()
            )
            if dev_logs:
                dev_logs_asc = list(reversed(dev_logs))
                device_logs_map[dev.device_id] = dev_logs_asc
                cpu_trend = _compute_trend([x.cpu_usage or 0.0 for x in dev_logs_asc], "%")
                mem_trend = _compute_trend([x.mem_usage or 0.0 for x in dev_logs_asc], "%")
                lat_trend = _compute_trend([x.latency_ms or 0.0 for x in dev_logs_asc], "ms")
                loss_max = max((x.packet_loss or 0.0) for x in dev_logs_asc)
                rx_err_delta = (dev_logs_asc[-1].rx_errors or 0) - (dev_logs_asc[0].rx_errors or 0)
                tx_err_delta = (dev_logs_asc[-1].tx_errors or 0) - (dev_logs_asc[0].tx_errors or 0)
                tx_drop_delta = (dev_logs_asc[-1].tx_drops or 0) - (dev_logs_asc[0].tx_drops or 0)
                latest = dev_logs_asc[-1]

                extra_detail = ""
                if (dev.name or "").lower() in prompt_lower or (dev.ip_address or "").lower() in prompt_lower:
                    extra_detail = (
                        f" | LatestTraffic={latest.traffic_mbps or 0.0:.1f}Mbps "
                        f"(In={latest.ingress_mbps or 0.0:.1f}, Out={latest.egress_mbps or 0.0:.1f}), "
                        f"PktBuf={latest.packet_buffers or 0.0:.1f}%, MsgBuf={latest.message_buffers or 0.0:.1f}%"
                    )

                trend_lines.append(
                    f"- {dev.name} ({len(dev_logs_asc)} sampel): CPU [{cpu_trend}] | MEM [{mem_trend}] | "
                    f"Latency [{lat_trend}] | MaxLoss={loss_max:.1f}% | "
                    f"DeltaErr(RX={rx_err_delta}, TX={tx_err_delta}, Drops={tx_drop_delta}){extra_detail}"
                )

        wan_section = "Belum ada log WAN di tabel wan_status_logs."
        if wan_logs_asc:
            latest_wan = wan_logs_asc[-1]
            dl_trend = _compute_trend([x.download_mbps or 0.0 for x in wan_logs_asc], "Mbps")
            ul_trend = _compute_trend([x.upload_mbps or 0.0 for x in wan_logs_asc], "Mbps")
            wan_lat_trend = _compute_trend([x.latency_ms or 0.0 for x in wan_logs_asc], "ms")
            wan_loss_max = max((x.packet_loss or 0.0) for x in wan_logs_asc)
            wan_err_rx = (wan_logs_asc[-1].rx_errors or 0) - (wan_logs_asc[0].rx_errors or 0)
            wan_err_tx = (wan_logs_asc[-1].tx_errors or 0) - (wan_logs_asc[0].tx_errors or 0)
            wan_section = (
                f"Provider={latest_wan.provider}, Interface={latest_wan.interface_name}, Status={latest_wan.status}, "
                f"Terkini(DL={latest_wan.download_mbps or 0.0:.1f}Mbps, UL={latest_wan.upload_mbps or 0.0:.1f}Mbps, "
                f"Latency={latest_wan.latency_ms or 0.0:.1f}ms, GW_Latency={latest_wan.gateway_latency_ms or 0.0:.1f}ms, "
                f"Loss={latest_wan.packet_loss or 0.0:.1f}%)\n"
                f"Tren ({len(wan_logs_asc)} sampel): DL [{dl_trend}] | UL [{ul_trend}] | "
                f"Latency [{wan_lat_trend}] | MaxLoss={wan_loss_max:.1f}% | DeltaErr(RX={wan_err_rx}, TX={wan_err_tx})"
            )

        alert_lines: List[str] = []
        for a in active_alerts:
            dev_name = a.device.name if a.device else f"Device#{a.device_id}"
            trig = a.triggered_at.strftime("%Y-%m-%d %H:%M:%S") if a.triggered_at else "-"
            ack_txt = f"ACK oleh {a.acknowledged_by}" if a.acknowledged else "BELUM DI-ACK"
            alert_lines.append(
                f"- Alert#{a.alert_id} [{a.severity}] {dev_name} ({a.type}) pada {trig} ({ack_txt}): {a.message}"
            )

        incident_lines: List[str] = []
        for inc in recent_incidents:
            dev_name = inc.device.name if inc.device else f"Device#{inc.device_id}"
            started = inc.started_at.strftime("%Y-%m-%d %H:%M:%S") if inc.started_at else "-"
            incident_lines.append(
                f"- Incident#{inc.incident_id} [{inc.severity}] {dev_name} ({inc.type}), Status={inc.status}, "
                f"Peak={inc.peak_metric or '-'}, Mulai={started}, Durasi={inc.duration_seconds or 0}s"
            )

        backup_lines: List[str] = []
        for bkp in recent_backups:
            dev_name = bkp.device.name if bkp.device else f"Device#{bkp.device_id}"
            ts_str = bkp.timestamp.strftime("%Y-%m-%d %H:%M:%S") if bkp.timestamp else "-"
            backup_lines.append(
                f"- Backup#{bkp.backup_id} {dev_name} [{bkp.category}] Status={bkp.status} Size={bkp.file_size} ({ts_str}, Trigger={bkp.trigger_by})"
            )

        client_lines: List[str] = []
        for c in top_clients:
            client_lines.append(
                f"- {c.hostname} ({c.client_ip}, Vendor={c.vendor}, AP={c.ap_name}): "
                f"Total={c.total_mbps or 0.0:.2f}Mbps (RX={c.rx_mbps or 0.0:.2f}, TX={c.tx_mbps or 0.0:.2f}), "
                f"TopApp={c.top_app}, Sessions={c.sessions or 0}, Status={c.status}"
            )

        predictive_analysis = build_predictive_context(
            devices=devices,
            device_logs_map=device_logs_map,
            session=session,
            reference_time=now,
            wan_logs_asc=wan_logs_asc,
            top_clients=top_clients,
        )
        issue_analysis = analyze_active_issues_context(
            devices=devices,
            device_logs_map=device_logs_map,
            wan_logs_asc=wan_logs_asc,
            active_alerts=active_alerts,
            top_clients=top_clients,
            user_prompt=user_prompt,
            issue_context=issue_context,
        )
        live_test_report = (
            run_live_diagnostic_tests(
                user_prompt,
                devices,
                active_alerts,
                top_clients,
                len(wan_logs_asc),
                recent_incidents=recent_incidents,
                recent_backups=recent_backups,
                predictive_analysis=predictive_analysis,
                issue_analysis=issue_analysis,
            )
            if run_live_probes
            else {"scopes": scopes, "duration_ms": 0, "checks": [], "context_block": ""}
        )
        live_prefix = f"{live_test_report['context_block']}\n\n" if live_test_report["context_block"] else ""
        project_files_ctx = build_project_files_context(user_prompt, scopes=scopes)

        context_text = (
            f"=== DATA TELEMETRI NYATA AGIVA NOC (Waktu Snapshot: {now.strftime('%Y-%m-%d %H:%M:%S')} WIB) ===\n"
            f"Ringkasan Global: TotalPerangkat={len(devices)}, UP={up_count}, DOWN={down_count}, "
            f"AlertAktif={len(active_alerts)}, IncidentTerbaru={len(recent_incidents)}, BackupTerbaru={len(recent_backups)}\n\n"
            f"{live_prefix}"
            f"[1. STATUS PERANGKAT TERKINI (DATABASE)]\n"
            + ("\n".join(device_lines) if device_lines else "Belum ada perangkat terdaftar di tabel devices.")
            + "\n\n[2. HISTORI TELEMETRI PERANGKAT (16 SAMPEL POLLING TERAKHIR)]\n"
            + ("\n".join(trend_lines) if trend_lines else "Belum ada histori log polling di device_status_logs.")
            + f"\n\n[3. TELEMETRI LINK WAN / ISP BIZNET]\n{wan_section}\n\n"
            + "[4. ALERT AKTIF (DETEKSI ANOMALI RULE-BASED)]\n"
            + ("\n".join(alert_lines) if alert_lines else "Tidak ada alert aktif saat ini.")
            + "\n\n[5. RIWAYAT INSIDEN (STATE MACHINE 10 MENIT) & BACKUP HARIAN]\n"
            + ("\n".join(incident_lines) if incident_lines else "Belum ada riwayat insiden tercatat.")
            + "\nBackup Terbaru:\n"
            + ("\n".join(backup_lines) if backup_lines else "Belum ada riwayat backup tercatat di backup_history.")
            + "\n\n[6. TOP 10 KLIEN & APLIKASI BANDWIDTH (TELEMETRI AP / FIREWALL)]\n"
            + ("\n".join(client_lines) if client_lines else "Belum ada data klien pada ap_client_telemetry.")
            + f"\n\n{predictive_analysis['context_block']}"
            + f"\n\n{issue_analysis['context_block']}"
            + f"\n\n{project_files_ctx['context_block']}"
        )

        return {
            "context_text": context_text,
            "live_tests": {
                "scopes": live_test_report["scopes"],
                "duration_ms": live_test_report["duration_ms"],
                "checks": live_test_report["checks"],
            },
            "predictive_analysis": {
                "sample_devices_ready": predictive_analysis["sample_devices_ready"],
                "cyclic_baseline_ready": predictive_analysis["cyclic_baseline_ready"],
                "cyclic_devices_ready": predictive_analysis["cyclic_devices_ready"],
                "cyclic_lookback_days": predictive_analysis["cyclic_lookback_days"],
                "high_risk_count": predictive_analysis["high_risk_count"],
                "medium_risk_count": predictive_analysis["medium_risk_count"],
                "signals": predictive_analysis["signals"],
            },
            "issue_analysis": {
                "issue_count": issue_analysis["issue_count"],
                "issues": issue_analysis["issues"],
            },
            "project_files": {
                "available_count": project_files_ctx["available_count"],
                "read_files": project_files_ctx["read_files"],
                "auto_loaded_files": project_files_ctx["auto_loaded_files"],
                "blocked_count": project_files_ctx["blocked_count"],
            },
            "stats": {
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S WIB"),
                "total_devices": len(devices),
                "up_devices": up_count,
                "down_devices": down_count,
                "active_alerts": len(active_alerts),
                "recent_incidents": len(recent_incidents),
                "wan_samples": len(wan_logs_asc),
                "top_clients_count": len(top_clients),
                "read_files_count": len(project_files_ctx["read_files"]),
            },
        }
    except Exception as e:
        logger.error(f"Gagal membangun konteks telemetri DB: {e}")
        return {
            "context_text": (
                f"=== DATA TELEMETRI NYATA AGIVA NOC ({now.strftime('%Y-%m-%d %H:%M:%S')} WIB) ===\n"
                f"Peringatan: Gagal membaca sebagian/seluruh data dari database ({e})."
            ),
            "live_tests": {"scopes": [], "duration_ms": 0, "checks": []},
            "predictive_analysis": {
                "sample_devices_ready": 0,
                "cyclic_baseline_ready": False,
                "cyclic_devices_ready": 0,
                "cyclic_lookback_days": CYCLIC_LOOKBACK_DAYS,
                "high_risk_count": 0,
                "medium_risk_count": 0,
                "signals": [],
            },
            "issue_analysis": {"issue_count": 0, "issues": []},
            "project_files": {"available_count": 0, "read_files": [], "blocked_count": 0},
            "stats": {
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S WIB"),
                "total_devices": 0,
                "up_devices": 0,
                "down_devices": 0,
                "active_alerts": 0,
                "recent_incidents": 0,
                "wan_samples": 0,
                "top_clients_count": 0,
                "db_error": str(e),
            },
        }
    finally:
        if close_session and session is not None:
            try:
                session.close()
            except Exception:
                pass
            db_session.remove()


def _sanitize_history(history: Optional[List[Dict[str, str]]], max_turns: int = 6) -> List[Dict[str, str]]:
    """Menyaring riwayat percakapan agar hanya berisi role user/assistant yang valid."""
    if not history or not isinstance(history, list):
        return []
    cleaned: List[Dict[str, str]] = []
    for item in history[-(max_turns * 2):]:
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        content = (item.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            cleaned.append({"role": role, "content": content[:4000]})
    return cleaned


def ask_deepseek_noc(
    prompt: str,
    history: Optional[List[Dict[str, str]]] = None,
    source: str = "web",
    session_override=None,
    run_live_probes: bool = True,
    issue_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Mengirim prompt user ke DeepSeek API beserta hasil live read-only testing dan konteks telemetri DB.
    Mengembalikan dictionary terstruktur dengan status success/error.
    """
    clean_prompt = (prompt or "").strip()
    if not clean_prompt:
        return {
            "success": False,
            "error": "Prompt tidak boleh kosong.",
            "source": source,
        }

    cfg = get_ai_config()
    telemetry = build_telemetry_context(
        clean_prompt,
        session_override=session_override,
        run_live_probes=run_live_probes,
        issue_context=issue_context,
    )

    if not cfg["configured"]:
        return {
            "success": False,
            "error": "DEEPSEEK_API_KEY belum diisi di file .env. Tambahkan DEEPSEEK_API_KEY=sk-... lalu coba lagi.",
            "model": cfg["model"],
            "stats": telemetry["stats"],
            "live_tests": telemetry["live_tests"],
            "predictive_analysis": telemetry.get("predictive_analysis", {"sample_devices_ready": 0, "cyclic_baseline_ready": False, "cyclic_devices_ready": 0, "cyclic_lookback_days": CYCLIC_LOOKBACK_DAYS, "high_risk_count": 0, "medium_risk_count": 0, "signals": []}),
            "issue_analysis": telemetry.get("issue_analysis", {"issue_count": 0, "issues": []}),
            "project_files": telemetry.get("project_files", {"available_count": 0, "read_files": [], "blocked_count": 0}),
            "source": source,
        }

    messages: List[Dict[str, str]] = [
        {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{telemetry['context_text']}"}
    ]
    messages.extend(_sanitize_history(history))
    messages.append({"role": "user", "content": clean_prompt})

    endpoint = f"{cfg['base_url']}/chat/completions"
    headers = {
        "Authorization": f"Bearer {cfg['api_key']}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": cfg["model"],
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": 1600,
        "stream": False,
    }

    try:
        resp = requests.post(endpoint, headers=headers, json=payload, timeout=cfg["timeout"])
        if resp.status_code == 401:
            return {
                "success": False,
                "error": "Autentikasi DeepSeek gagal (401 Unauthorized). Periksa kembali DEEPSEEK_API_KEY di .env.",
                "model": cfg["model"],
                "stats": telemetry["stats"],
                "live_tests": telemetry["live_tests"],
                "source": source,
            }
        if resp.status_code == 402:
            return {
                "success": False,
                "error": "Saldo/kuota DeepSeek API habis (402 Payment Required).",
                "model": cfg["model"],
                "stats": telemetry["stats"],
                "live_tests": telemetry["live_tests"],
                "source": source,
            }
        if resp.status_code == 429:
            return {
                "success": False,
                "error": "Batas rate-limit DeepSeek API tercapai (429). Silakan tunggu sebentar lalu ulangi.",
                "model": cfg["model"],
                "stats": telemetry["stats"],
                "live_tests": telemetry["live_tests"],
                "source": source,
            }
        if not resp.ok:
            err_snippet = (resp.text or "")[:250]
            return {
                "success": False,
                "error": f"DeepSeek API mengembalikan HTTP {resp.status_code}: {err_snippet}",
                "model": cfg["model"],
                "stats": telemetry["stats"],
                "live_tests": telemetry["live_tests"],
                "source": source,
            }

        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            return {
                "success": False,
                "error": "Respons DeepSeek tidak memiliki output choices.",
                "model": cfg["model"],
                "stats": telemetry["stats"],
                "live_tests": telemetry["live_tests"],
                "source": source,
            }

        reply_text = ((choices[0].get("message") or {}).get("content") or "").strip()
        if not reply_text:
            reply_text = "AI tidak mengembalikan isi jawaban."

        return {
            "success": True,
            "reply": reply_text,
            "model": data.get("model", cfg["model"]),
            "usage": data.get("usage", {}),
            "stats": telemetry["stats"],
            "live_tests": telemetry["live_tests"],
            "predictive_analysis": telemetry.get("predictive_analysis", {"sample_devices_ready": 0, "cyclic_baseline_ready": False, "cyclic_devices_ready": 0, "cyclic_lookback_days": CYCLIC_LOOKBACK_DAYS, "high_risk_count": 0, "medium_risk_count": 0, "signals": []}),
            "issue_analysis": telemetry.get("issue_analysis", {"issue_count": 0, "issues": []}),
            "project_files": telemetry.get("project_files", {"available_count": 0, "read_files": [], "blocked_count": 0}),
            "source": source,
        }
    except requests.Timeout:
        logger.warning("DeepSeek API request timed out.")
        return {
            "success": False,
            "error": f"Koneksi ke DeepSeek API timeout setelah {cfg['timeout']} detik.",
            "model": cfg["model"],
            "stats": telemetry["stats"],
            "live_tests": telemetry["live_tests"],
            "project_files": telemetry.get("project_files", {"available_count": 0, "read_files": [], "blocked_count": 0}),
            "source": source,
        }
    except requests.RequestException as exc:
        logger.error(f"DeepSeek API request error: {exc}")
        return {
            "success": False,
            "error": f"Gagal terhubung ke DeepSeek API: {exc}",
            "model": cfg["model"],
            "stats": telemetry["stats"],
            "live_tests": telemetry["live_tests"],
            "project_files": telemetry.get("project_files", {"available_count": 0, "read_files": [], "blocked_count": 0}),
            "source": source,
        }
    except Exception as exc:
        logger.error(f"Unexpected error in ask_deepseek_noc: {exc}")
        return {
            "success": False,
            "error": f"Kesalahan internal AI Assistant: {exc}",
            "model": cfg["model"],
            "stats": telemetry["stats"],
            "live_tests": telemetry["live_tests"],
            "project_files": telemetry.get("project_files", {"available_count": 0, "read_files": [], "blocked_count": 0}),
            "source": source,
        }
