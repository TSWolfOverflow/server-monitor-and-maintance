#!/usr/bin/env python3
import argparse
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

P = argparse.ArgumentParser()
P.add_argument("--lang", choices=["en", "vi"], default="en")
args = P.parse_args()
def msg(en, vi):
  return vi if args.lang == "vi" else en

def releases():
  url = "https://www.php.net/releases/index.php?json&max=100"
  with urllib.request.urlopen(url, timeout=20) as response:
    data = json.load(response)
  result = {}
  for key, item in data.items():
    if not isinstance(item, dict):
      continue
    version = item.get("version", key)
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
      continue
    for source in item.get("source", []):
      sha = source.get("sha256", "")
      if source.get("filename") == f"php-{version}.tar.xz" and re.fullmatch(r"[a-fA-F0-9]{64}", sha):
        parts = tuple(map(int, version.split(".")))
        branch = parts[:2]
        if branch not in result or parts > result[branch][0]:
          result[branch] = (parts, version, sha)
  if not result:
    raise ValueError("No verified-format release records")
  return sorted(result.values(), reverse=True)

def main():
  root = Path(__file__).resolve().parent
  while True:
    print(msg("\n1. Inventory\n2. Discover / install PHP side by side\n0. Exit",
              "\n1. Kiem ke\n2. Tim / cai PHP song song\n0. Thoat"))
    choice = input("> ").strip()
    if choice == "0":
      return
    if choice == "1":
      subprocess.run(["bash", str(root / "php-audit.sh")], check=False)
    elif choice == "2":
      try:
        rows = releases()
      except (OSError, ValueError, TypeError) as exc:
        print(msg("Release discovery failed:", "Khong lay duoc phien ban:"), exc)
        continue
      print(msg("Release candidates only; support and compatibility are not verified.",
                "Danh sach phien ban; chua xac minh ho tro va tuong thich."))
      for i, (_, version, _) in enumerate(rows, 1):
        print(f"{i}. PHP {version}")
      selected = input(msg("Select number (0 cancels): ", "Chon so (0 de huy): "))
      if not selected.isdecimal() or not 1 <= int(selected) <= len(rows):
        continue
      _, version, sha = rows[int(selected)-1]
      if os.geteuid() == 0:
        print(msg("Run build as a non-root user.", "Chay build bang user khong phai root."))
        continue
      if not version.startswith("8.5."):
        print(msg("Build profile not implemented for this branch.", "Chua co cau hinh build cho nhanh nay."))
        continue
      print(msg("Install only. No CLI, FPM or Nginx switch. Read the guide first.",
                "Chi cai dat. Khong doi CLI, FPM hay Nginx. Doc huong dan truoc."))
      print(f"PHP {version} -> /opt/php-{version}")
      if input(msg("Type version to confirm: ", "Nhap lai phien ban de xac nhan: ")) == version:
        subprocess.run(["bash", str(root / "php-build.sh"), version, sha], check=False)

if __name__ == "__main__":
  try:
    main()
  except (EOFError, KeyboardInterrupt):
    print()
