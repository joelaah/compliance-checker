from src.files import read_report

def export_summary(base_dir, name):
    return read_report(base_dir, name).strip()
