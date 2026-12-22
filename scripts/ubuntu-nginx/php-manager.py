#!/usr/bin/env python3
"""Small Ubuntu PHP manager. No automatic production cutover."""
import argparse
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+\Z')
SHA = re.compile(r'[a-fA-F0-9]{64}\Z')


def parse_releases(data):
  rows = {}
  for key, item in data.items():
    if not isinstance(item, dict):
      continue
    version = item.get('version', key)
    if not isinstance(version, str) or not VERSION.fullmatch(version):
      continue
    for source in item.get('source', []):
      sha = source.get('sha256', '')
      if source.get('filename') == f'php-{version}.tar.xz' and isinstance(sha, str) and SHA.fullmatch(sha):
        parts = tuple(map(int, version.split('.')))
        if parts[:2] not in rows or parts > rows[parts[:2]][0]:
          rows[parts[:2]] = (parts, version, sha)
  return sorted(rows.values(), reverse=True)


def discover():
  url = 'https://www.php.net/releases/index.php?json&max=100'
  with urllib.request.urlopen(url, timeout=20) as response:
    rows = parse_releases(json.load(response))
  if not rows:
    raise ValueError('No release records; check upstream schema')
  return rows


def run(*args):
  subprocess.run(args, check=True)


def ubuntu():
  return 'ID=ubuntu' in Path('/etc/os-release').read_text().splitlines()


def main():
  parser = argparse.ArgumentParser()
  parser.add_argument('--lang', choices=['en', 'vi'], default='en')
  args = parser.parse_args()
  def t(en, vi):
    return vi if args.lang == 'vi' else en
  while True:
    print(t('\n1. Inventory\n2. Discover / build PHP\n3. Install build dependencies\n4. List installed PHP\n0. Exit', '\n1. Kiem ke\n2. Tim / build PHP\n3. Cai thu vien build\n4. Liet ke PHP da cai\n0. Thoat'))
    try:
      choice = input('> ').strip()
      if choice == '0':
        return
      if choice == '1':
        run('bash', str(ROOT / 'php-audit.sh'))
      elif choice == '4':
        run('bash', str(ROOT / 'php-inventory.sh'))
      elif choice == '3':
        if not ubuntu():
          raise ValueError('Ubuntu required')
        if input(t('Type INSTALL to confirm: ', 'Nhap INSTALL de xac nhan: ')) == 'INSTALL':
          run('bash', str(ROOT / 'php-dependencies.sh'))
      elif choice == '2':
        rows = discover()
        print(t('Stable release candidates; support and compatibility not verified.', 'Phien ban stable; chua xac minh ho tro va tuong thich.'))
        for i, (_, version, _) in enumerate(rows, 1):
          print(f'{i}. PHP {version}')
        selected = input(t('Select number (0 cancels): ', 'Chon so (0 de huy): '))
        if not selected.isdecimal() or not 1 <= int(selected) <= len(rows):
          continue
        _, version, sha = rows[int(selected)-1]
        if not ubuntu() or os.geteuid() == 0:
          raise ValueError('Ubuntu and non-root build user required')
        print(t('Side-by-side build only. Existing services unchanged.', 'Chi build song song. Khong doi dich vu hien tai.'))
        if input(t('Type version to confirm: ', 'Nhap lai phien ban de xac nhan: ')) == version:
          run('bash', str(ROOT / 'php-build.sh'), version, sha)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
      print(t('Failed:', 'That bai:'), exc)


if __name__ == '__main__':
  try:
    main()
  except (KeyboardInterrupt, EOFError):
    print()
