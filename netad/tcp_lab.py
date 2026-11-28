"""로컬 TCP 서버/클라이언트 (Python socket)

- 서버: 요청 REQUEST_SIZE 바이트를 받으면 '처리 시간'만큼 기다린 뒤 RESPONSE_SIZE 바이트 응답.
  delay 모드일 때는 처리 시간에 '인위적 서비스 지연'을 더한다 (애플리케이션 내부 sleep).
  → 네트워크 전송 지연이나 패킷 손실이 아니라 '서비스 응답 지연'이다.
- 클라이언트: 1회 연결 = 1개 실험 단위. 출발 포트를 미리 bind 해서 로그에 기록한다.
"""
import socket
import threading
import time

from . import config as C


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


class LabServer:
    def __init__(self, host=C.HOST, port=C.SERVER_PORT):
        self.host, self.port = host, port
        self.sock = None
        self.running = False
        self.next_delay = 0.0          # 다음 요청에 적용할 서버 대기시간(초) - 제어 코드가 설정
        self.handled = []              # (클라이언트 포트, 적용 대기시간, 받은 바이트)
        self._lock = threading.Lock()

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((self.host, self.port))
        self.sock.listen(16)
        self.running = True
        threading.Thread(target=self._loop, daemon=True).start()

    def set_next_delay(self, seconds):
        with self._lock:
            self.next_delay = seconds

    def _loop(self):
        while self.running:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                break
            with self._lock:
                d = self.next_delay
            threading.Thread(target=self._handle, args=(conn, addr, d), daemon=True).start()

    def _handle(self, conn, addr, delay):
        try:
            conn.settimeout(10)
            req = _recv_exact(conn, C.REQUEST_SIZE)
            time.sleep(delay)                       # 서버 처리 시간 (+ 인위적 지연)
            conn.sendall(b"R" * C.RESPONSE_SIZE)
            # 클라이언트가 먼저 닫을 때까지 대기 (클라이언트 FIN → 서버 FIN 순서로 통일)
            while conn.recv(1024):
                pass
            self.handled.append((addr[1], delay, len(req)))
        except OSError:
            pass
        finally:
            conn.close()

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


def run_client_trial(port, timeout=C.CLIENT_TIMEOUT, host=C.HOST):
    """1회 TCP 연결 시도. 결과 dict 반환."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.bind((host, 0))                  # 출발 포트를 미리 확정 → 로그와 패킷을 정확히 매칭
    src_port = s.getsockname()[1]
    t0 = time.perf_counter()
    res = dict(client_port=src_port, server_port=port, connected=False,
               bytes_sent=0, bytes_received=0, error="")
    try:
        s.connect((host, port))
        res["connected"] = True
        s.sendall(b"Q" * C.REQUEST_SIZE)
        res["bytes_sent"] = C.REQUEST_SIZE
        data = _recv_exact(s, C.RESPONSE_SIZE)
        res["bytes_received"] = len(data)
    except OSError as e:
        res["error"] = type(e).__name__ + ": " + str(e)
    finally:
        s.close()
    res["client_elapsed_s"] = round(time.perf_counter() - t0, 6)
    return res


def port_is_closed(port, host=C.HOST):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def port_is_free(port, host=C.HOST):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()
