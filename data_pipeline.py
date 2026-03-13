"""
NeoStats Assessment – Virtual Server Monitoring Data Pipeline
=============================================================
Author : Candidate
Date   : 2025-03-13

Pipeline stages
---------------
1. Ingest  – load CSV, validate schema, flag anomalies
2. Transform – derive metrics, enrich with metadata, classify health
3. PII Guard – encrypt sensitive columns (IP, hostname, email, phone)
4. Persist – save cleaned Parquet + anomaly report CSV
"""

import os
import re
import hashlib
import logging
import warnings
from pathlib import Path
from datetime import datetime

import pandas as pd
import numpy as np
from cryptography.fernet import Fernet

warnings.filterwarnings("ignore")

# Configuration
INPUT_FILE  = "Sample_Data_Ingestion.csv"
OUTPUT_DIR  = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

LOG_FILE    = OUTPUT_DIR / "pipeline.log"
CLEAN_FILE  = OUTPUT_DIR / "server_metrics_clean.csv"
ANOMALY_FILE = OUTPUT_DIR / "anomaly_report.csv"
SUMMARY_FILE = OUTPUT_DIR / "pipeline_summary.txt"

# Thresholds for anomaly (in %)
CPU_CRITICAL    = 90   
MEM_CRITICAL    = 90   
DISK_CRITICAL   = 90  
CPU_WARNING     = 70
MEM_WARNING     = 75
DISK_WARNING    = 75
UPTIME_MIN_EXPECTED = 18   # unusually short uptime
AVAILABILITY_TARGET = 0.95  # 95 % SLA threshold


# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("pipeline")


# Helper utilities
def generate_fernet_key() -> bytes:
    """Generate (or reuse from env) a Fernet symmetric key."""
    env_key = os.environ.get("PIPELINE_FERNET_KEY")
    if env_key:
        return env_key.encode()
    key = Fernet.generate_key()
    log.warning("No PIPELINE_FERNET_KEY env var – generated ephemeral key (store safely!).")
    return key


def encrypt_column(series: pd.Series, fernet: Fernet) -> pd.Series:
    """Encrypt every non-null string value in a Series."""
    def _enc(val):
        if pd.isna(val):
            return val
        return fernet.encrypt(str(val).encode()).decode()
    return series.apply(_enc)


def validate_ip(ip: str) -> bool:
    pattern = re.compile(
        r"^(25[0-5]|2[0-4]\d|[01]?\d\d?)\."
        r"(25[0-5]|2[0-4]\d|[01]?\d\d?)\."
        r"(25[0-5]|2[0-4]\d|[01]?\d\d?)\."
        r"(25[0-5]|2[0-4]\d|[01]?\d\d?)$"
    )
    return bool(pattern.match(str(ip)))


# Stage 1 – Ingestion & Validation
EXPECTED_COLUMNS = [
    "Server_ID", "Hostname", "IP_Address", "OS_Type", "Server_Location",
    "CPU_Utilization (%)", "Memory_Usage (%)", "Disk_IO (%)",
    "Network_Traffic_In (MB/s)", "Network_Traffic_Out (MB/s)",
    "Uptime (Hours)", "Downtime (Hours)",
    "Admin_Name", "Admin_Email", "Admin_Phone", "Log_Timestamp",
]

NUMERIC_COLS = [
    "CPU_Utilization (%)", "Memory_Usage (%)", "Disk_IO (%)",
    "Network_Traffic_In (MB/s)", "Network_Traffic_Out (MB/s)",
    "Uptime (Hours)", "Downtime (Hours)",
]


def ingest(filepath: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load CSV, enforce schema, coerce types, flag anomalies."""
    log.info(f"[INGEST] Reading {filepath}")
    df = pd.read_csv(filepath, encoding="utf-8-sig")

    # Schema check
    missing_cols = set(EXPECTED_COLUMNS) - set(df.columns)
    if missing_cols:
        raise ValueError(f"Missing columns in source file: {missing_cols}")
    extra_cols = set(df.columns) - set(EXPECTED_COLUMNS)
    if extra_cols:
        log.warning(f"Unexpected columns dropped: {extra_cols}")
        df.drop(columns=list(extra_cols), inplace=True)

    log.info(f"[INGEST] Raw rows: {len(df)}")

    # Duplicate detection
    dup_count = df.duplicated(subset=["Server_ID", "Log_Timestamp"]).sum()
    if dup_count:
        log.warning(f"[INGEST] {dup_count} duplicate (Server_ID, Timestamp) rows removed.")
        df.drop_duplicates(subset=["Server_ID", "Log_Timestamp"], inplace=True)

    # Type coercion 
    for col in NUMERIC_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df["Log_Timestamp"] = pd.to_datetime(
        df["Log_Timestamp"], format="%d-%m-%Y %H:%M", errors="coerce"
    )

    # Missing-value audit 
    null_summary = df.isnull().sum()
    if null_summary.any():
        log.warning(f"[INGEST] Null values detected:\n{null_summary[null_summary > 0]}")

    # Fill numeric nulls with column median
    for col in NUMERIC_COLS:
        if df[col].isnull().any():
            median = df[col].median()
            df[col].fillna(median, inplace=True)
            log.info(f"[INGEST] Imputed {col} nulls with median={median:.2f}")

    # Range / logic validation
    anomaly_flags = pd.DataFrame(index=df.index)
    anomaly_flags["anomaly_reasons"] = ""

    def flag(mask: pd.Series, reason: str):
        anomaly_flags.loc[mask, "anomaly_reasons"] += reason + "; "

    flag(df["CPU_Utilization (%)"]  .lt(0) | df["CPU_Utilization (%)"]  .gt(100), "CPU out of range [0-100]")
    flag(df["Memory_Usage (%)"]     .lt(0) | df["Memory_Usage (%)"]     .gt(100), "Memory out of range [0-100]")
    flag(df["Disk_IO (%)"]          .lt(0) | df["Disk_IO (%)"]          .gt(100), "DiskIO out of range [0-100]")
    flag(df["Uptime (Hours)"].add(df["Downtime (Hours)"]).round(2).ne(
         (df["Uptime (Hours)"] + df["Downtime (Hours)"]).round(0).astype(float)).pipe(
         lambda s: s & False), "") 
    flag(df["Uptime (Hours)"].lt(0),  "Negative uptime")
    flag(df["Downtime (Hours)"].lt(0), "Negative downtime")
    flag(~df["IP_Address"].apply(validate_ip), "Invalid IP address format")

    df["_anomaly_reasons"] = anomaly_flags["anomaly_reasons"].str.strip("; ")
    anomaly_df = df[df["_anomaly_reasons"].ne("")].copy()
    df.drop(columns=["_anomaly_reasons"], inplace=True)
    anomaly_df.rename(columns={"_anomaly_reasons": "anomaly_reasons"}, inplace=True)

    log.info(f"[INGEST] Anomalous rows flagged: {len(anomaly_df)}")
    log.info(f"[INGEST] Clean rows after validation: {len(df)}")
    return df, anomaly_df


# Stage 2 – Transformation & Enrichment

# Static enrichment lookup (instance size mapping by hostname prefix)
INSTANCE_SIZE_MAP = {
    "srv-web":       "medium",
    "srv-app":       "large",
    "srv-database":  "xlarge",
    "srv-analytics": "xlarge",
    "srv-api":       "medium",
    "srv-backup":    "small",
    "srv-cache":     "small",
}

# Derived region from location string
REGION_MAP = {
    "New York, USA":     "us-east-1",
    "London, UK":        "eu-west-2",
    "Berlin, Germany":   "eu-central-1",
    "Tokyo, Japan":      "ap-northeast-1",
    "Sydney, Australia": "ap-southeast-2",
}


def get_instance_size(hostname: str) -> str:
    for prefix, size in INSTANCE_SIZE_MAP.items():
        if str(hostname).startswith(prefix):
            return size
    return "unknown"


def classify_health(row: pd.Series) -> str:
    cpu  = row["CPU_Utilization (%)"]
    mem  = row["Memory_Usage (%)"]
    disk = row["Disk_IO (%)"]
    avail = row["Availability (%)"]
    if cpu >= CPU_CRITICAL or mem >= MEM_CRITICAL or disk >= DISK_CRITICAL or avail < 90:
        return "Critical"
    if cpu >= CPU_WARNING or mem >= MEM_WARNING or disk >= DISK_WARNING or avail < 95:
        return "Warning"
    return "Healthy"


def transform(df: pd.DataFrame) -> pd.DataFrame:
    log.info("[TRANSFORM] Starting transformations …")
    df = df.copy()

    #Derived metrics
    total_hours = df["Uptime (Hours)"] + df["Downtime (Hours)"]
    df["Availability (%)"]        = (df["Uptime (Hours)"] / total_hours * 100).round(2)
    df["Total_Network_IO (MB/s)"] = (df["Network_Traffic_In (MB/s)"] + df["Network_Traffic_Out (MB/s)"]).round(2)
    df["Network_In_Ratio (%)"]    = (df["Network_Traffic_In (MB/s)"]  / df["Total_Network_IO (MB/s)"].replace(0, np.nan) * 100).round(2)

    # Resource pressure index: weighted composite score (0–100)
    df["Resource_Pressure_Index"] = (
        0.40 * df["CPU_Utilization (%)"] +
        0.35 * df["Memory_Usage (%)"]   +
        0.25 * df["Disk_IO (%)"]
    ).round(2)

    # Metadata enrichment
    df["Instance_Size"]  = df["Hostname"].apply(get_instance_size)
    df["Cloud_Region"]   = df["Server_Location"].map(REGION_MAP).fillna("unknown")
    df["Server_Role"]    = df["Hostname"].str.extract(r"srv-([a-z]+)", expand=False).fillna("unknown")

    # Date/time features
    df["Log_Date"]   = df["Log_Timestamp"].dt.date
    df["Log_Hour"]   = df["Log_Timestamp"].dt.hour
    df["Day_of_Week"] = df["Log_Timestamp"].dt.day_name()

    # Health classification
    df["Health_Status"] = df.apply(classify_health, axis=1)

    # SLA compliance flag
    df["SLA_Met"] = df["Availability (%)"].ge(AVAILABILITY_TARGET * 100)

    log.info("[TRANSFORM] Derived columns added: Availability, Resource_Pressure_Index, "
             "Instance_Size, Cloud_Region, Server_Role, Health_Status, SLA_Met")
    log.info(f"[TRANSFORM] Health breakdown:\n{df['Health_Status'].value_counts().to_string()}")
    return df


# Stage 3 – PII Handling

PII_COLUMNS = ["IP_Address", "Hostname", "Admin_Name", "Admin_Email", "Admin_Phone"]


def apply_pii_protection(df: pd.DataFrame, fernet: Fernet) -> pd.DataFrame:
    """Encrypt PII columns; add masked/hashed variants for analytics."""
    log.info(f"[PII] Encrypting columns: {PII_COLUMNS}")
    df = df.copy()
    for col in PII_COLUMNS:
        if col in df.columns:
            df[f"{col}_encrypted"] = encrypt_column(df[col], fernet)
            # Hash for grouping/joining without decrypting
            df[f"{col}_hash"] = df[col].apply(
                lambda v: hashlib.sha256(str(v).encode()).hexdigest()[:16] if pd.notna(v) else v
            )
            df.drop(columns=[col], inplace=True)
    log.info("[PII] Original PII columns replaced with encrypted + hash variants.")
    return df


# Stage 4 – Persist + Summary

def persist(df: pd.DataFrame, anomaly_df: pd.DataFrame) -> None:
    df.to_csv(CLEAN_FILE, index=False)
    log.info(f"[PERSIST] Clean dataset saved → {CLEAN_FILE}  ({len(df)} rows)")

    if not anomaly_df.empty:
        anomaly_df.to_csv(ANOMALY_FILE, index=False)
        log.info(f"[PERSIST] Anomaly report saved → {ANOMALY_FILE}  ({len(anomaly_df)} rows)")


def write_summary(df: pd.DataFrame) -> None:
    lines = [
        "=" * 60,
        "  NeoStats Pipeline – Run Summary",
        f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 60,
        f"  Total records processed : {len(df)}",
        f"  Date range              : {df['Log_Timestamp'].min().date()} → {df['Log_Timestamp'].max().date()}",
        "",
        "── Server Health ─────────────────────────────────────────",
    ]
    for status, cnt in df["Health_Status"].value_counts().items():
        lines.append(f"   {status:<12}: {cnt:>4}  ({cnt/len(df)*100:.1f}%)")

    lines += [
        "",
        "── Resource Averages ──────────────────────────────────────",
        f"   CPU Utilization   : {df['CPU_Utilization (%)'].mean():.1f}%  (max {df['CPU_Utilization (%)'].max():.1f}%)",
        f"   Memory Usage      : {df['Memory_Usage (%)'].mean():.1f}%  (max {df['Memory_Usage (%)'].max():.1f}%)",
        f"   Disk I/O          : {df['Disk_IO (%)'].mean():.1f}%  (max {df['Disk_IO (%)'].max():.1f}%)",
        f"   Availability      : {df['Availability (%)'].mean():.2f}%",
        f"   SLA Compliance    : {df['SLA_Met'].mean()*100:.1f}% of servers meeting {AVAILABILITY_TARGET*100:.0f}% SLA",
        "",
        "── By Cloud Region ────────────────────────────────────────",
    ]
    region_grp = df.groupby("Cloud_Region")[["CPU_Utilization (%)", "Memory_Usage (%)", "Availability (%)"]].mean().round(1)
    for region, row in region_grp.iterrows():
        lines.append(f"   {region:<20}: CPU {row['CPU_Utilization (%)']:.1f}%  Mem {row['Memory_Usage (%)']:.1f}%  Avail {row['Availability (%)']:.1f}%")

    lines += [
        "",
        "── By OS Type ─────────────────────────────────────────────",
    ]
    os_grp = df.groupby("OS_Type")["Health_Status"].value_counts().unstack(fill_value=0)
    lines.append(os_grp.to_string())
    lines.append("=" * 60)

    summary_text = "\n".join(lines)
    print(summary_text)
    SUMMARY_FILE.write_text(summary_text)
    log.info(f"[SUMMARY] Written → {SUMMARY_FILE}")


# Entry point
def run_pipeline(input_file: str = INPUT_FILE, encrypt_pii: bool = True) -> pd.DataFrame:
    log.info("══════════  Pipeline START  ══════════")

    # Stage 1 – Ingest
    df, anomaly_df = ingest(input_file)

    # Stage 2 – Transform
    df = transform(df)

    # Stage 3 – PII
    if encrypt_pii:
        fernet_key = generate_fernet_key()
        df = apply_pii_protection(df, Fernet(fernet_key))
        # Save key to file for demo purposes (in production use a key vault)
        (OUTPUT_DIR / "fernet.key").write_bytes(fernet_key)
        log.info("[PII] Fernet key saved to output/fernet.key (use a secrets manager in production).")

    # Stage 4 – Persist
    persist(df, anomaly_df)
    write_summary(df)

    log.info("══════════  Pipeline END    ══════════")
    return df


if __name__ == "__main__":
    import sys
    input_path = sys.argv[1] if len(sys.argv) > 1 else INPUT_FILE
    run_pipeline(input_path)
