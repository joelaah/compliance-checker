from pathlib import Path

def read_report(base_dir, filename):
    target = Path(base_dir) / filename
    return target.read_text(encoding='utf-8')
