"""실험 자동 실행: 집단별로 캡처 파일을 분리하고, 매 연결마다 실험 로그를 기록"""
import csv
import os
import random
import time
from datetime import datetime

from . import config as C
from .tcp_lab import LabServer, run_client_trial, port_is_closed, port_is_free

LOG_COLUMNS = ["exp_order", "group", "condition", "trial_in_group", "role",
               "capture_file", "client_port", "server_port", "server_delay_s",
               "connected", "bytes_sent", "bytes_received", "client_elapsed_s",
               "error", "timestamp"]


def run_experiment(run_dir, groups, capture_factory, log=print):
    """
    capture_factory(pcap_path) → start()/stop() 를 가진 캡처 객체
    반환: 실험 로그 CSV 경로
    """
    cap_dir = os.path.join(run_dir, "captures")
    os.makedirs(cap_dir, exist_ok=True)
    log_path = os.path.join(run_dir, "data", "experiment_log.csv")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    if not port_is_free(C.SERVER_PORT):
        raise RuntimeError(f"서버 포트 {C.SERVER_PORT} 가 이미 사용 중입니다. config.py 에서 바꾸세요.")
    if not port_is_closed(C.CLOSED_PORT):
        raise RuntimeError(f"CLOSED_PORT {C.CLOSED_PORT} 에서 서비스가 실행 중입니다. 다른 포트로 바꾸세요.")

    rng = random.Random(C.RANDOM_SEED)
    server = LabServer()
    server.start()
    time.sleep(0.5)

    order = 0
    with open(log_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=LOG_COLUMNS)
        w.writeheader()
        try:
            for gname, cond, n, role in groups:
                pcap = os.path.join(cap_dir, f"{gname}.pcapng")
                log(f"\n[{gname}] 조건={cond}, {n}회 → 캡처 파일 {pcap}")
                cap = capture_factory(pcap)
                cap.start()
                for i in range(1, n + 1):
                    order += 1
                    delay = rng.uniform(C.NORMAL_PROC_MIN, C.NORMAL_PROC_MAX)
                    if cond == "delay":
                        delay += rng.uniform(C.DELAY_EXTRA_MIN, C.DELAY_EXTRA_MAX)
                    port = C.CLOSED_PORT if cond == "fail" else C.SERVER_PORT
                    server_delay = "" if cond == "fail" else round(delay, 6)
                    server.set_next_delay(delay)
                    r = run_client_trial(port)
                    w.writerow(dict(exp_order=order, group=gname, condition=cond,
                                    trial_in_group=i, role=role,
                                    capture_file=os.path.basename(pcap),
                                    server_delay_s=server_delay,
                                    timestamp=datetime.now().isoformat(timespec="milliseconds"),
                                    **r))
                    f.flush()
                    if i % 10 == 0 or i == n:
                        log(f"  {i}/{n} 완료 (마지막: connected={r['connected']}, "
                            f"{r['client_elapsed_s']:.3f}s {r['error'][:40]})")
                    time.sleep(rng.uniform(C.INTER_TRIAL_MIN, C.INTER_TRIAL_MAX))
                time.sleep(C.CAPTURE_TAIL_WAIT)
                cap.stop()
        finally:
            server.stop()
    return log_path
