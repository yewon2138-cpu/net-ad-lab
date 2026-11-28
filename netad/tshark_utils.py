"""TShark 찾기, 인터페이스 선택, 캡처 시작/종료, 필드 추출"""
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

IS_WINDOWS = os.name == "nt"

COMMON_WINDOWS_PATHS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]


def find_tshark(explicit=None):
    """tshark 실행 파일 경로를 찾는다. PATH 에 없어도 기본 설치 경로를 확인한다."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("TSHARK_PATH"):
        candidates.append(os.environ["TSHARK_PATH"])
    w = shutil.which("tshark")
    if w:
        candidates.append(w)
    if IS_WINDOWS:
        candidates += COMMON_WINDOWS_PATHS
        pf = os.environ.get("ProgramFiles")
        if pf:
            candidates.append(os.path.join(pf, "Wireshark", "tshark.exe"))
    else:
        candidates += ["/usr/bin/tshark", "/usr/local/bin/tshark"]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def _run(args, timeout=30):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")


def tshark_version(tshark):
    r = _run([tshark, "-v"])
    return (r.stdout.splitlines() or ["unknown"])[0].strip()


def list_interfaces(tshark):
    """`tshark -D` 결과를 [(번호, 설명)] 로 반환"""
    r = _run([tshark, "-D"])
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r"^\s*(\d+)\.\s+(.*)$", line)
        if m:
            out.append((m.group(1), m.group(2).strip()))
    return out, r.stderr


def pick_loopback(interfaces):
    """Npcap Loopback Adapter(\\Device\\NPF_Loopback) 또는 리눅스 lo 를 자동 선택"""
    for num, desc in interfaces:
        d = desc.lower()
        if "npf_loopback" in d or "loopback" in d:
            return num, desc
    for num, desc in interfaces:
        if re.match(r"^lo(\s|$)", desc):
            return num, desc
    return None, None


class Capture:
    """tshark 로 PCAPNG 캡처. start() → (실험) → stop()"""

    def __init__(self, tshark, interface, out_file, bpf_filter):
        self.tshark = tshark
        self.interface = interface
        self.out_file = out_file
        self.bpf_filter = bpf_filter
        self.proc = None
        self.stderr_lines = []
        self._started = threading.Event()

    def _reader(self):
        for line in self.proc.stderr:
            self.stderr_lines.append(line.rstrip())
            if "Capturing on" in line:
                self._started.set()

    def start(self, wait=15.0):
        args = [self.tshark, "-i", str(self.interface), "-f", self.bpf_filter,
                "-F", "pcapng", "-w", self.out_file]
        kw = {}
        if IS_WINDOWS:
            kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True,
                                     encoding="utf-8", errors="replace", **kw)
        threading.Thread(target=self._reader, daemon=True).start()
        if not self._started.wait(wait):
            if self.proc.poll() is not None:
                raise RuntimeError("tshark 가 바로 종료됨:\n" + "\n".join(self.stderr_lines))
            print("  [경고] 'Capturing on' 메시지를 받지 못했지만 계속 진행합니다.")
        time.sleep(1.0)  # 드라이버가 실제로 패킷을 받기 시작할 여유

    def stop(self, timeout=15.0):
        if self.proc is None or self.proc.poll() is not None:
            return
        try:
            if IS_WINDOWS:
                self.proc.send_signal(signal.CTRL_BREAK_EVENT)  # tshark 가 정상 종료하도록
            else:
                self.proc.send_signal(signal.SIGINT)
            self.proc.wait(timeout=timeout)
        except Exception:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()


def extract_fields(tshark, pcap_file, fields, out_csv):
    """PCAPNG → 패킷별 CSV (tshark -T fields)"""
    args = [tshark, "-r", pcap_file, "-T", "fields",
            "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
    for f in fields:
        args += ["-e", f]
    r = subprocess.run(args, capture_output=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("tshark 필드 추출 실패: " + r.stderr.decode("utf-8", "replace"))
    with open(out_csv, "wb") as f:
        f.write(r.stdout)
    return out_csv
