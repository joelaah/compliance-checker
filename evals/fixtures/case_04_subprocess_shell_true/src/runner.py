import subprocess
import sys

def echo_arg(user_arg):
    proc = subprocess.run(args=f"{sys.executable} -c \"import sys; print('ok')\" {user_arg}", shell=True, capture_output=True, text=True)
    return proc.stdout.strip()
