"""
실험 설정값 모음 (모든 값과 근거를 한 곳에 기록)
-------------------------------------------------
이 파일의 값은 실행할 때마다 results/<run>/reports/experiment_config.json 에
근거(rationale)와 함께 자동 저장된다.
"""

# ── 통신 대상 ───────────────────────────────────────────────
HOST = "127.0.0.1"          # localhost 에서만 실험 (외부 서버 불필요)
SERVER_PORT = 50007         # 실험용 TCP 서버가 열 포트
CLOSED_PORT = 50099         # 서비스를 실행하지 않는 포트 (연결 실패 재현용)

# ── 데이터 크기 (정상/지연 동일) ─────────────────────────────
REQUEST_SIZE = 256          # 클라이언트 → 서버 요청 바이트 수
RESPONSE_SIZE = 1024        # 서버 → 클라이언트 응답 바이트 수

# ── 시간 설정 (초) ──────────────────────────────────────────
# 정상 처리 시간: 모든 요청(정상/지연 공통)에 적용되는 서버 처리 시간
NORMAL_PROC_MIN = 0.005     # 5 ms
NORMAL_PROC_MAX = 0.030     # 30 ms
# 인위적 서비스 응답 지연: C집단에만 '추가로' 더해지는 서버 내부 대기 시간
DELAY_EXTRA_MIN = 0.400     # 400 ms
DELAY_EXTRA_MAX = 1.200     # 1200 ms
# 실험 사이 간격
INTER_TRIAL_MIN = 0.050
INTER_TRIAL_MAX = 0.200
# 클라이언트 타임아웃 (지연 최대값보다 충분히 커서 지연 통신은 '느리지만 성공'함)
CLIENT_TIMEOUT = 5.0

# ── 실험 집단 ──────────────────────────────────────────────
# (이름, 조건, 횟수, 역할)
GROUPS_FULL = [
    ("TRAIN",    "normal", 100, "train"),
    ("A_normal", "normal", 50,  "eval"),
    ("B_fail",   "fail",   50,  "eval"),
    ("C_delay",  "delay",  50,  "eval"),
]
GROUPS_QUICK = [            # 소규모 테스트용
    ("TRAIN",    "normal", 20, "train"),
    ("A_normal", "normal", 5,  "eval"),
    ("B_fail",   "fail",   5,  "eval"),
    ("C_delay",  "delay",  5,  "eval"),
]

RANDOM_SEED = 42            # 시간 변동 난수 시드 (재현성)

# ── 모델 설정 (요청 조건 그대로, 평가 결과를 보고 바꾸지 않음) ──
IFOREST_PARAMS = dict(n_estimators=100, random_state=42, contamination="auto")

# 보조 분석(참고용): 학습(정상) 데이터 점수의 하위 5% 를 임계값으로 쓰는 판정.
# 평가 데이터·정답 라벨은 전혀 사용하지 않는다. 주 결과는 항상 contamination='auto'.
SUPPLEMENTARY_TRAIN_PERCENTILE = 5

# ── 캡처 설정 ──────────────────────────────────────────────
CAPTURE_START_WAIT = 15.0   # tshark 가 캡처 시작을 알릴 때까지 최대 대기
CAPTURE_TAIL_WAIT = 2.0     # 마지막 통신 후 캡처 종료 전 대기 (늦은 FIN/ACK 수집)

# ── tshark 추출 필드 ────────────────────────────────────────
TSHARK_FIELDS = [
    "frame.number",
    "frame.time_relative",
    "frame.len",
    "ip.src",                       # (추가) 흐름 식별 기록용 - 학습 특징 아님
    "ip.dst",                       # (추가) 흐름 식별 기록용 - 학습 특징 아님
    "tcp.stream",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.len",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "tcp.flags.fin",
    "tcp.flags.push",               # (추가) 실제 데이터 전송 세그먼트 확인용
    "tcp.analysis.retransmission",
    "tcp.analysis.ack_rtt",
]

# ── 모델 입력 특징 (식별 정보 제외) ───────────────────────────
MODEL_FEATURES = [
    "pkt_count",          # 전체 패킷 수
    "mean_pkt_len",       # 평균 패킷 길이
    "std_pkt_len",        # 패킷 길이 표준편차
    "duration",           # 통신 지속 시간
    "mean_iat",           # 평균 패킷 시간 간격
    "max_iat",            # (추가) 최대 패킷 시간 간격
    "syn_ratio",          # SYN 비율
    "ack_ratio",          # ACK 비율
    "rst_ratio",          # RST 비율
    "fin_ratio",          # FIN 비율
    "retrans_ratio",      # 재전송 의심 패킷 비율
    "total_payload",      # TCP 페이로드 총 바이트
    "payload_pkt_ratio",  # 페이로드가 있는 패킷 비율
]

RATIONALE = {
    "HOST": "외부 서버/다른 컴퓨터 없이 localhost 에서만 실험한다는 조건.",
    "SERVER_PORT/CLOSED_PORT": "50000번대는 잘 쓰이지 않는 포트. CLOSED_PORT 는 실험 전에 실제로 닫혀 있는지 자동 확인한다.",
    "REQUEST_SIZE/RESPONSE_SIZE": "작은 API 요청/응답 수준(256B/1KB). 정상과 지연 집단이 동일 크기를 써야 차이가 '시간'에서만 생긴다.",
    "NORMAL_PROC": "정상 상황에서도 서버 처리 시간은 매번 다르다. 가벼운 API 서버의 처리 시간 수준(수~수십 ms)을 균등분포 5~30ms 로 흉내냈다.",
    "DELAY_EXTRA": "C집단은 서버 애플리케이션이 응답 전 400~1200ms 를 추가로 대기(time.sleep)한다. 정상 처리시간의 10배 이상이라 '느림'이 명확하고, 1초 안팎은 사용자가 지연을 체감하는 수준이다. 클라이언트 타임아웃(5초)보다 훨씬 작아 연결 실패가 아닌 '느린 성공'이 된다. 이는 네트워크 전송 지연이나 패킷 손실이 아니라 '서비스(애플리케이션) 처리 지연'이다.",
    "INTER_TRIAL": "연결 사이 50~200ms 간격을 두어 각 연결을 독립된 실험 단위로 만든다(포트 재사용·겹침 방지).",
    "CLIENT_TIMEOUT": "지연 최대값(1.2s)의 4배 이상. 지연 통신이 타임아웃으로 실패하지 않게 한다.",
    "FAIL_METHOD": "B집단은 서비스가 실행되지 않은 CLOSED_PORT 로 connect() 한다. 운영체제가 RST 로 거부한다(Windows 는 거부 후 SYN 을 몇 번 더 재시도하는 특성이 있어 약 2초가 걸릴 수 있음).",
    "DELAY_CONTROL": "지연 여부는 요청 내용으로 알리지 않고 실험 제어 코드가 서버의 모드 변수를 바꿔 결정한다. 따라서 정상/지연의 요청 바이트는 완전히 같다.",
    "RANDOM_SEED": "난수 시드를 고정해 같은 설정으로 다시 실행하면 같은 지연값 순서가 나온다.",
    "IFOREST_PARAMS": "과제 조건: n_estimators=100, random_state=42, contamination='auto'. 평가 결과를 본 뒤 바꾸지 않는다.",
    "SUPPLEMENTARY_TRAIN_PERCENTILE": "contamination='auto' 는 점수 기준(offset=-0.5)을 원 논문 값으로 고정한다. 정상 통신이 거의 똑같은 모양이면 정상 점수들이 이 기준 근처에 몰려 정상도 많이 이상으로 판정될 수 있다(개발 환경 시험에서 관찰됨). 그래서 주 결과는 그대로 두고, 학습 데이터만으로 정한 임계값(학습 점수 하위 5%)을 '보조 결과'로 함께 보고한다. 평가 데이터를 보고 정한 값이 아니며 평가 라벨을 쓰지 않는다.",
    "CAPTURE_TAIL_WAIT": "마지막 연결의 FIN/ACK 패킷이 캡처되기 전에 캡처가 끝나지 않도록 2초 대기.",
    "FIELD_ip.src/ip.dst": "흐름이 127.0.0.1 끼리의 통신인지 기록·검증용. 모델 특징에는 쓰지 않는다.",
    "FIELD_tcp.flags.push": "데이터를 실은 세그먼트를 Wireshark 에서 확인하기 쉽게 하려고 추가. 모델 특징에는 쓰지 않는다.",
    "FEATURE_max_iat": "서비스 응답 지연은 '요청 후 응답까지 한 번의 긴 공백'으로 나타나므로, 평균 간격보다 최대 간격이 이를 더 직접 보여준다.",
    "FEATURE_payload": "TCP 페이로드 관련 특징으로 총 페이로드 바이트, 페이로드가 있는 패킷 비율을 사용.",
    "EXCLUDED_FROM_MODEL": "집단명, 정답 라벨, 실험 번호, tcp.stream 번호, IP, 포트, 서버 측 지연 설정값은 정답을 간접 노출하므로 모델 입력에서 제외. ack_rtt 평균과 서버 응답 대기시간은 트러블슈팅 규칙과 통계에만 사용.",
}
