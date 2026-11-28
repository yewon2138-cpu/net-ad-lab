# 🛡️ NET-AD LAB (Network Anomaly Detection Lab)

**비지도학습 기반 네트워크 패킷 이상 탐지 및 트러블슈팅 지원 시스템**의 연구용 웹앱입니다.
localhost TCP 통신 250회를 TShark 로 캡처한 본 실험 결과를 바탕으로, 대시보드·패킷 분석·Isolation Forest 이상 탐지·
임계값 비교·규칙 기반 트러블슈팅·연구 원리 정보를 제공합니다.

> 원래 실험(`netad_project`)과 이 웹앱(`net-ad-lab`)은 **별도 결과물**입니다.
> 웹앱은 원래 실험 코드(`netad/` 폴더)를 **수정하지 않은 사본**으로 불러와 사용하며,
> 원래 실험 결과(`data/original/`)와 웹앱이 다시 계산한 결과를 화면에서 구분해 표시합니다.

---

## 메뉴 구성

| 메뉴 | 내용 |
|---|---|
| 대시보드 | 패킷 수, 흐름 수, 학습/평가 수, 정확도·정밀도·재현율·F1·오탐률(원래 실험), 집단별 통계·그래프 |
| 패킷 분석 | 집단별 TCP 플래그 비교, 흐름별 패킷 타임라인·표, 특징 분포, 로컬 TShark 연계 방법 |
| 머신러닝 이상 탐지 | 같은 설정의 Isolation Forest 실제 실행, 새 특징 CSV 업로드(형식 검증), 직접 입력 |
| 임계값 · 성능 비교 | 기본(0) vs 보조(학습 하위 5%) 임계값, 혼동행렬, 탐지율/오탐률, 오탐·미탐 사례, 원래 vs 재계산 |
| 트러블슈팅 지원 | 기존 규칙으로 원인 후보·근거 제시, 정상 기준 대비 z-score, 한계 안내 |
| 원리 · 연구 정보 | TCP/IP 4계층, Wireshark/TShark, Isolation Forest, 특징 13개, 설정, 한계, 참고문헌 |

---

## 폴더 구조

```
net-ad-lab/
├─ app.py                     Streamlit 앱 (진입점)
├─ requirements.txt           배포용 라이브러리
├─ .streamlit/config.toml     차콜·민트 다크 테마, 업로드 5MB 제한
├─ netad/                     원래 실험 코드 사본 (수정 금지, tools/original_code_sha256.txt 로 확인)
├─ webapp_core/               웹앱 전용 코드 (analysis.py, charts.py, ui.py)
├─ tools/export_public_data.py  본 실험 결과 → 공개용 비식별 데이터 변환
├─ data/                      공개용 데이터 (변환 스크립트가 생성)
├─ export_data.bat            변환 스크립트 더블클릭 실행
└─ run_local.bat              내 컴퓨터에서 앱 실행
```

---

## 1단계. 본 실험 결과를 공개용 데이터로 변환 (내 노트북)

1. ZIP 을 `C:\net-ad-lab` 에 풉니다.
2. 명령 프롬프트(cmd):

```bat
cd /d C:\net-ad-lab
python -m pip install -r requirements.txt
python tools\export_public_data.py "C:\netad_project\results\run_full_20261128_210000"
```

마지막 줄의 폴더 이름은 **본 실험 결과 폴더 이름으로 바꾸세요** (`C:\netad_project\results` 안에 있음).
`완료: 흐름 250개, 패킷 ...개`, `확인된 IP: ['127.0.0.1']` 이 나오면 성공입니다.

- 원본 결과 폴더는 **읽기만** 하고 수정하지 않습니다.
- 제거되는 정보: IP 주소, 포트 번호, tcp.stream 번호, 절대 캡처 시각, tshark 설치 경로(사용자 이름 포함 가능),
  캡처 장치 이름(GUID), 오류 메시지 원문, 원본 PCAPNG.
- 127.0.0.1 이 아닌 IP 가 하나라도 있으면 **변환을 중단**합니다.

## 2단계. 내 컴퓨터에서 먼저 실행해 보기

```bat
python -m streamlit run app.py
```

브라우저가 `http://localhost:8501` 로 열립니다. 6개 메뉴를 하나씩 눌러 오류가 없는지 확인하세요. (종료: cmd 에서 Ctrl+C)

## 3단계. GitHub 저장소 만들기 (웹 브라우저만 사용)

1. https://github.com 가입/로그인
2. 오른쪽 위 **+** → **New repository**
3. Repository name: `net-ad-lab` · **Public** 선택 · 나머지 체크하지 않음 → **Create repository**
4. 새 저장소 화면에서 **uploading an existing file** 링크 클릭
5. 파일 탐색기에서 `C:\net-ad-lab` **안의 내용 전체**(app.py, requirements.txt, README.md, netad, webapp_core, tools, data, .streamlit 등)를 선택해 브라우저 창으로 끌어다 놓기
   - `.streamlit` 폴더가 안 보이면 탐색기 **보기 → 숨긴 항목** 체크
   - `__pycache__` 폴더는 올리지 않아도 됩니다
6. 아래 **Commit changes** 클릭
7. 저장소 첫 화면에 `app.py` 와 `requirements.txt` 가 **맨 위(루트)** 에 보여야 합니다. (`net-ad-lab/app.py` 처럼 폴더 안에 들어가 있으면 배포할 때 경로를 그에 맞게 적어야 합니다)

> 올리기 전 확인: `data` 폴더에 `.pcapng`/`.pcap` 파일이 없어야 합니다. `.gitignore` 가 막아 주지만 웹 업로드에서는 직접 확인하세요.

## 4단계. Streamlit Community Cloud 배포

1. https://share.streamlit.io 접속 → **Continue with GitHub** 로 로그인 → GitHub 권한 허용
2. 오른쪽 위 **Create app** → **Deploy a public app from GitHub** (또는 "Yup, I have an app")
3. 입력
   - Repository: `내아이디/net-ad-lab`
   - Branch: `main`
   - Main file path: `app.py`
   - App URL: 원하는 주소 (예: `net-ad-lab` → `https://net-ad-lab.streamlit.app`, 이미 쓰이면 다른 이름)
4. **Advanced settings** → Python version **3.12** 선택 → Save
   - Python 버전은 배포 후에 바꿀 수 없어서, 바꾸려면 앱을 삭제하고 다시 배포해야 합니다.
5. **Deploy** → 2~5분 기다리면 앱이 열립니다. 그 주소가 **공개 링크**입니다.
6. 코드를 GitHub 에서 수정하면 앱이 자동으로 다시 반영됩니다.

### 배포 오류가 나면
| 증상 | 해결 |
|---|---|
| `ModuleNotFoundError` | requirements.txt 가 저장소 루트에 있는지 확인 |
| `data 폴더에 다음 파일이 없습니다` 화면 | 1단계 변환 후 `data` 폴더를 GitHub 에 올렸는지 확인 |
| 설치 단계에서 Python 3.14 관련 오류 | 앱 삭제 후 Advanced settings 에서 Python 3.12 로 재배포 |
| 한동안 접속이 없어 앱이 잠듦 | 화면의 "Yes, get this app back up!" 클릭 (무료 플랜 특성) |
| 오른쪽 아래 Manage app → 로그 | 오류 메시지 확인 가능 |

---

## 개인정보 · 공개 데이터 원칙

- 공개 웹앱은 **localhost(127.0.0.1) 실험 데이터와 비식별 특징 CSV만** 다룹니다.
- PCAPNG 업로드 기능은 없습니다. PCAPNG 분석은 내 컴퓨터의 TShark(원래 실험 프로그램)로 합니다.
- 업로드한 특징 CSV 는 서버 메모리에서만 분석되고 저장되지 않으며, IP·포트 열은 분석 전에 자동 제거합니다.
- **개인 통신을 캡처한 데이터, 학교/가정 네트워크 패킷, 다른 사람의 통신 기록은 업로드하지 마세요.**

## 원래 실험 결과 vs 웹앱 재계산

- **원래 실험 결과** (`data/original/`, 화면의 민트색 배지): Windows 본 실험 때 저장된 값을 그대로 표시.
- **웹앱 재계산** (보라색 배지): 같은 데이터·같은 설정(`n_estimators=100, random_state=42, contamination='auto'`)으로
  서버에서 다시 실행한 값. 라이브러리 버전이 달라 아주 작은 차이가 날 수 있으며, 화면에 최대 차이와 판정 일치율을 표시합니다.
- 임계값은 평가 데이터에 맞춰 자동 최적화하지 않습니다. 보조 임계값은 **정상 학습 데이터 점수 하위 5%** 로만 정합니다.

## 검증 범위

- 개발 환경(Linux, Python 3.13, pandas 3.0, scikit-learn 1.9)에서 **실제 localhost 캡처 데이터**로 변환 스크립트,
  모델 재계산(원래 결과와 점수 차이 1e-16 수준), 업로드 검증(누락 열·문자·음수·비율 초과·빈 파일·5MB 초과·CP949·IP 열),
  6개 메뉴의 데이터 처리 코드를 실행해 확인했습니다.
- 개발 환경에 Streamlit·Plotly 를 설치할 수 없어 **실제 브라우저 화면 렌더링은 확인하지 못했습니다** →
  2단계(로컬 실행)에서 직접 확인하세요.
