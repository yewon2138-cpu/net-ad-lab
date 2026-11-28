"""
NET-AD LAB (Network Anomaly Detection Lab)
비지도학습 기반 네트워크 패킷 이상 탐지 및 트러블슈팅 지원 시스템 - 연구용 웹앱

실행: streamlit run app.py
"""
import numpy as np
import pandas as pd
import streamlit as st

st.set_page_config(page_title="NET-AD LAB", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="auto")

from netad import config as C  # noqa: E402  (기존 본 실험 코드 사본 - 수정하지 않음)
from webapp_core import analysis as A  # noqa: E402
from webapp_core import charts as CH  # noqa: E402
from webapp_core.ui import inject_css, hero, cards, note, badge, show_df, show_fig  # noqa: E402

inject_css()
GK = A.GROUP_KO
FEAT_KO = {
    "pkt_count": ("전체 패킷 수", "흐름에 속한 패킷 개수", "개"),
    "mean_pkt_len": ("평균 패킷 길이", "frame.len 평균 (헤더 포함 바이트)", "B"),
    "std_pkt_len": ("패킷 길이 표준편차", "frame.len 표준편차, 패킷 1개면 0", "B"),
    "duration": ("통신 지속 시간", "첫 패킷~마지막 패킷 시간", "초"),
    "mean_iat": ("평균 패킷 간격", "연속 패킷 사이 시간의 평균", "초"),
    "max_iat": ("최대 패킷 간격", "연속 패킷 사이 시간의 최댓값 (응답 지연 = 긴 공백)", "초"),
    "syn_ratio": ("SYN 비율", "SYN 플래그 패킷 수 ÷ 전체", "0~1"),
    "ack_ratio": ("ACK 비율", "ACK 플래그 패킷 수 ÷ 전체", "0~1"),
    "rst_ratio": ("RST 비율", "RST 플래그 패킷 수 ÷ 전체", "0~1"),
    "fin_ratio": ("FIN 비율", "FIN 플래그 패킷 수 ÷ 전체", "0~1"),
    "retrans_ratio": ("재전송 의심 비율", "tcp.analysis.retransmission 표시 패킷 ÷ 전체", "0~1"),
    "total_payload": ("페이로드 합계", "tcp.len 합계 (애플리케이션 데이터 바이트)", "B"),
    "payload_pkt_ratio": ("페이로드 패킷 비율", "tcp.len > 0 인 패킷 ÷ 전체", "0~1"),
}


# ── 데이터/모델 캐시 ─────────────────────────────────────────
@st.cache_data(show_spinner=False)
def get_data():
    return A.load_flows(), A.load_packets(), A.load_meta(), A.load_original()


@st.cache_resource(show_spinner="Isolation Forest 학습 중...")
def get_recomputed():
    flows = A.load_flows()
    return A.recompute(flows)


def pct(x):
    return "-" if x is None else f"{x*100:.1f}%"


# ── 사이드바 ─────────────────────────────────────────────────
PAGES = ["대시보드", "패킷 분석", "머신러닝 이상 탐지", "임계값 · 성능 비교", "트러블슈팅 지원", "원리 · 연구 정보"]
with st.sidebar:
    st.markdown("### 🛡️ NET-AD LAB")
    st.caption("Network Anomaly Detection Lab")
    page = st.radio("메뉴", PAGES, label_visibility="collapsed")
    st.markdown("---")
    st.caption("공개 웹앱은 localhost(127.0.0.1) 실험에서 얻은 비식별 데이터만 다룹니다. "
               "개인 통신 패킷, 실제 IP/포트가 담긴 파일, PCAPNG 는 업로드하지 마세요.")

ok, missing = A.data_status()
if not ok:
    hero("SETUP REQUIRED", "NET-AD LAB", "공개용 실험 데이터가 아직 없습니다.")
    st.error("data 폴더에 다음 파일이 없습니다: " + ", ".join(missing))
    st.markdown("""
**해결 방법** (로컬 Windows 노트북에서)
```bat
cd /d C:\\net-ad-lab
python tools\\export_public_data.py "C:\\netad_project\\results\\run_full_날짜_시각"
```
생성된 `data` 폴더를 GitHub 저장소에 올린 뒤 앱을 새로고침하세요. 자세한 내용은 README 를 참고하세요.
""")
    st.stop()

flows, packets, meta, orig = get_data()
R = get_recomputed()
plat = str(meta.get("original_environment", {}).get("platform", ""))
IS_WIN = plat.lower().startswith("windows")


def source_banner():
    env = meta.get("original_environment", {})
    txt = (f"데이터 출처: <b>{meta.get('source_run','?')}</b> · 플랫폼 {env.get('platform','?')} · "
           f"TShark {env.get('tshark_version','기록 없음')} · 흐름 {meta.get('n_flows')}개 · 패킷 {meta.get('n_packets')}개")
    note(txt)
    if not IS_WIN:
        note("⚠️ 이 데이터는 Windows 본 실험이 아닌 <b>개발 검증용 데이터</b>입니다. 연구 결과로 인용하지 마세요.", "warn")


# ══════════════════════════════════════════════════════════
# 1. 대시보드
# ══════════════════════════════════════════════════════════
def page_dashboard():
    hero("RESEARCH DASHBOARD", "NET-AD LAB",
         "비지도학습(Isolation Forest) 기반 네트워크 패킷 이상 탐지 및 트러블슈팅 지원 시스템")
    source_banner()
    n_tr = int((flows.role == "train").sum())
    n_ev = int((flows.role == "eval").sum())
    cards([("전체 패킷 수", f"{len(packets):,}", "localhost TCP 캡처"),
           ("TCP 통신 흐름 수", f"{len(flows):,}", "연결 시도 1회 = 1흐름"),
           ("학습 데이터", f"{n_tr}", "정상 통신만"),
           ("평가 데이터", f"{n_ev}", "A 정상 · B 실패 · C 지연")])

    s = orig.get("summary")
    st.markdown("### 성능 지표 " + badge("orig"), unsafe_allow_html=True)
    if s:
        cards([("정확도", pct(s["accuracy"]), "Accuracy"), ("정밀도", pct(s["precision"]), "Precision"),
               ("재현율", pct(s["recall"]), "Recall"), ("F1-score", pct(s["f1"]), "F1"),
               ("오탐률", pct(s["fpr"]), "FPR (A 정상 중 이상 판정)"),
               ("B 연결 실패 탐지율", pct(s["detection_rate_by_fault"].get("B_fail")), "기본 임계값"),
               ("C 응답 지연 탐지율", pct(s["detection_rate_by_fault"].get("C_delay")), "기본 임계값"),
               ("보조 임계값 오탐률", pct(s.get("supplementary", {}).get("fpr")), "학습 하위 5% 기준")])
        note("위 값은 Windows 본 실험 때 계산되어 저장된 결과를 그대로 표시합니다. "
             "웹앱에서 다시 계산한 값은 <b>임계값 · 성능 비교</b> 메뉴에서 따로 확인하세요.")
    else:
        st.info("원래 실험 성능 요약 파일이 없습니다.")

    st.markdown("### 집단별 통계")
    keys = ["pkt_count", "duration", "max_iat", "rst_ratio", "retrans_ratio", "total_payload"]
    t = flows.groupby("group")[keys].mean().reindex([g for g in A.GROUP_ORDER if g in set(flows.group)])
    t.insert(0, "흐름 수", flows.groupby("group").size())
    t.index = [GK[g] for g in t.index]
    t.columns = ["흐름 수"] + [FEAT_KO[k][0] + " (평균)" for k in keys]
    show_df(t.reset_index().rename(columns={"index": "집단"}).round(4))

    show_fig(CH.group_feature_bars(flows, [(k, FEAT_KO[k][0]) for k in keys]), "dash_bars")
    if "results" in orig:
        o = orig["results"]
        c1, c2 = st.columns([1, 1])
        with c1:
            show_fig(CH.score_box(o, s.get("supplementary", {}).get("threshold") if s else None,
                                  "집단별 이상 점수 (원래 실험)"), "dash_box")
        with c2:
            show_fig(CH.sequence(o, s.get("supplementary", {}).get("threshold") if s else None), "dash_seq")
    if orig.get("figures"):
        with st.expander("원래 실험에서 생성된 보고서용 PNG 그래프 보기"):
            for p in orig["figures"]:
                st.image(p)


# ══════════════════════════════════════════════════════════
# 2. 패킷 분석
# ══════════════════════════════════════════════════════════
def page_packets():
    hero("PACKET ANALYSIS", "패킷 분석", "정상 통신 · TCP 연결 실패 · 서비스 응답 지연의 패킷 수준 비교")
    source_banner()
    t1, t2, t3, t4 = st.tabs(["집단 비교", "흐름별 패킷 조회", "특징 분포", "PCAPNG 분석 (로컬)"])
    with t1:
        show_fig(CH.flag_composition(packets), "pk_flags")
        g = packets.groupby("group")
        tb = pd.DataFrame({
            "흐름 수": g["flow_id"].nunique(),
            "흐름당 패킷 수": g.size() / g["flow_id"].nunique(),
            "평균 패킷 길이(B)": g["frame_len"].mean(),
            "평균 패킷 간격(ms)": g["iat"].mean() * 1000,
            "최대 패킷 간격(ms)": g["iat"].max() * 1000,
            "RST 패킷": g["rst"].sum(), "재전송 의심 패킷": g["retrans"].sum(),
            "페이로드 합(B)/흐름": g["tcp_len"].sum() / g["flow_id"].nunique(),
        }).reindex([x for x in A.GROUP_ORDER if x in set(packets.group)])
        tb.index = [GK[x] for x in tb.index]
        show_df(tb.round(3).reset_index().rename(columns={"index": "집단"}))
        note("정상(학습·A)과 응답 지연(C)은 패킷 수·길이·플래그가 같고 <b>요청과 응답 사이 시간 간격</b>만 다릅니다. "
             "연결 실패(B)는 SYN-ACK 없이 RST 로 끝나고 데이터가 전혀 오가지 않습니다.")
    with t2:
        c1, c2 = st.columns([1, 2])
        with c1:
            grp = st.selectbox("집단", [x for x in A.GROUP_ORDER if x in set(flows.group)], format_func=lambda x: GK[x])
            ids = flows.loc[flows.group == grp, "flow_id"].tolist()
            fid = st.selectbox("흐름 ID", ids)
            fr = flows[flows.flow_id == fid].iloc[0]
            st.markdown(f"**{fid}** · {GK[fr.group]} · 실험 순서 {int(fr.exp_order)}")
            show_df(pd.DataFrame({"특징": [FEAT_KO[k][0] for k in A.FEATURES],
                                  "값": [round(float(fr[k]), 6) for k in A.FEATURES]}), height=320)
        with c2:
            pk = packets[packets.flow_id == fid]
            show_fig(CH.flow_ladder(pk), "pk_ladder")
            view = pk[["pkt_no", "t_in_flow", "iat", "direction", "flags", "frame_len", "tcp_len", "retrans", "ack_rtt"]].copy()
            view.columns = ["번호", "흐름 내 시각(s)", "이전과 간격(s)", "방향", "TCP 플래그", "패킷 길이(B)",
                            "페이로드(B)", "재전송 의심", "ACK RTT(s)"]
            show_df(view)
    with t3:
        k = st.selectbox("비교할 특징", A.FEATURES, format_func=lambda x: f"{FEAT_KO[x][0]} ({x})")
        log = st.checkbox("로그 축 (값 차이가 클 때)", value=k in ("duration", "max_iat", "mean_iat"))
        d = flows.copy()
        if log:
            d[k] = d[k].clip(lower=1e-6)
        show_fig(CH.dist_compare(d, k, f"{FEAT_KO[k][0]} [{FEAT_KO[k][2]}]", log), "pk_dist")
        st.caption(FEAT_KO[k][1])
    with t4:
        note("공개 웹앱은 개인정보 보호를 위해 <b>PCAPNG 업로드를 받지 않습니다</b>. "
             "PCAPNG 분석은 내 컴퓨터의 TShark 로 실행하는 기존 프로그램(netad_project)에서 하세요.", "warn")
        st.markdown("""
**1) 기존 프로그램으로 캡처 파일 다시 분석**
```bat
cd /d C:\\netad_project
python run_lab.py analyze results\\run_full_날짜_시각
```
**2) TShark 로 특정 흐름만 직접 보기** (실험 로그의 client_port 사용)
```bat
"C:\\Program Files\\Wireshark\\tshark.exe" -r results\\run_full_날짜_시각\\captures\\C_delay.pcapng -Y "tcp.port==포트번호"
```
**3) 패킷별 필드 CSV 추출**
```bat
"C:\\Program Files\\Wireshark\\tshark.exe" -r 파일.pcapng -T fields -E header=y -E separator=, -e frame.number -e frame.time_relative -e frame.len -e tcp.stream -e tcp.len -e tcp.flags.syn -e tcp.flags.ack -e tcp.flags.reset -e tcp.flags.fin -e tcp.analysis.retransmission -e tcp.analysis.ack_rtt > packets.csv
```
**4) 웹앱용 비식별 데이터로 변환**
```bat
cd /d C:\\net-ad-lab
python tools\\export_public_data.py "C:\\netad_project\\results\\run_full_날짜_시각"
```
변환 스크립트는 IP·포트·stream 번호·절대 시각·장치 이름을 지우고, 127.0.0.1 이외의 IP 가 하나라도 있으면 중단합니다.
흐름 특징 CSV 는 **머신러닝 이상 탐지 → 새 CSV 업로드**에서 바로 분석할 수 있습니다.
""")


# ══════════════════════════════════════════════════════════
# 3. 머신러닝 이상 탐지
# ══════════════════════════════════════════════════════════
def page_ml():
    hero("ANOMALY DETECTION", "머신러닝 이상 탐지",
         "정상 학습 데이터로만 학습한 Isolation Forest 로 이상 점수와 이상 여부를 계산합니다")
    st.markdown(badge("web") + " 이 페이지의 결과는 웹앱 서버에서 실제로 모델을 실행한 값입니다.", unsafe_allow_html=True)
    cards([("모델", "Isolation Forest", "scikit-learn"),
           ("n_estimators", "100", "트리 개수"),
           ("random_state", "42", "재현성"),
           ("contamination", "'auto'", "기본 임계값 0")])
    t1, t2, t3 = st.tabs(["실험 데이터로 실행", "새 특징 CSV 업로드", "직접 입력"])
    with t1:
        st.markdown(f"학습: 정상 **{len(R['train'])}**개 · 평가: **{len(R['eval'])}**개 · 특징 **{len(A.FEATURES)}**개 "
                    "(집단명·라벨·실험 번호·IP·포트·stream 번호는 입력에서 제외)")
        res = pd.concat([R["train"], R["eval"]]).sort_values("exp_order")
        show_fig(CH.score_box(res, R["threshold_supp"], "집단별 이상 점수 (웹앱 재계산)"), "ml_box")
        c1, c2 = st.columns([1, 2])
        with c1:
            gsel = st.multiselect("집단 필터", [g for g in A.GROUP_ORDER if g in set(res.group)],
                                  default=[g for g in A.GROUP_ORDER if g in set(res.group)], format_func=lambda x: GK[x])
        with c2:
            only = st.radio("표시", ["전체", "이상 판정만", "정상 판정만"], horizontal=True)
        v = res[res.group.isin(gsel)]
        if only == "이상 판정만":
            v = v[v.pred_anomaly == 1]
        elif only == "정상 판정만":
            v = v[v.pred_anomaly == 0]
        out = v[["flow_id", "exp_order", "group", "role", "if_decision", "if_score_samples", "pred_anomaly",
                 "pred_anomaly_supp"] + A.FEATURES].copy()
        out["group"] = out.group.map(GK)
        out["pred_anomaly"] = out.pred_anomaly.map({1: "이상", 0: "정상"})
        out["pred_anomaly_supp"] = out.pred_anomaly_supp.map({1: "이상", 0: "정상"})
        out = out.rename(columns={"flow_id": "흐름", "exp_order": "순서", "group": "집단", "role": "용도",
                                  "if_decision": "이상 점수(decision)", "if_score_samples": "score_samples",
                                  "pred_anomaly": "판정(기본)", "pred_anomaly_supp": "판정(보조)"})
        show_df(out.round(5), height=420)
        st.download_button("결과 CSV 다운로드", out.to_csv(index=False).encode("utf-8-sig"),
                           "netadlab_recomputed_results.csv", "text/csv")
    with t2:
        note("업로드 가능한 파일: <b>흐름별 특징 CSV</b> (13개 특징 열 필수, 5MB · 5,000행 이하). "
             "IP·포트 등 식별 열이 있으면 분석 전에 자동 제거합니다. 업로드한 파일은 서버에 저장하지 않습니다. "
             "<b>개인 통신을 캡처한 데이터는 올리지 마세요.</b>", "warn")
        st.download_button("입력 형식 예시 CSV 받기 (실험 평가 데이터 6행)", A.template_csv(flows),
                           "netadlab_template.csv", "text/csv")
        with st.expander("필수 열과 규칙"):
            show_df(pd.DataFrame({"열 이름": A.FEATURES, "의미": [FEAT_KO[k][0] for k in A.FEATURES],
                                  "단위/범위": [FEAT_KO[k][2] for k in A.FEATURES]}))
            st.caption("선택 열(있으면 규칙 기반 원인 후보 분석도 수행): " + ", ".join(A.RULE_COLS))
        up = st.file_uploader("특징 CSV 업로드", type=["csv"])
        if up is not None:
            df, errs, warns = A.validate_upload(up.getvalue())
            for e in errs:
                st.error(e)
            for w in warns:
                st.warning(w)
            if df is not None:
                r = A.score_new(R["model"], df, R["threshold_supp"])
                n_an = int(r.pred_anomaly.sum())
                cards([("입력 흐름", str(len(r)), "검증 통과"), ("이상 (기본)", str(n_an), "decision < 0"),
                       ("이상 (보조)", str(int((r['판정_보조'] == '이상').sum())), f"decision < {R['threshold_supp']:+.3f}"),
                       ("평균 점수", f"{r.if_decision.mean():+.4f}", "낮을수록 이상")])
                show_df(r[["flow_id", "if_decision", "판정_기본", "판정_보조"] + A.FEATURES].round(5), height=360)
                an = r[r.pred_anomaly == 1]
                if len(an):
                    st.markdown("#### 이상 판정 흐름의 원인 후보 (규칙 기반, 참고용)")
                    tdf = A.troubleshoot_rows(an, R["base"])
                    show_df(tdf.drop(columns=["zscores"]))
                st.download_button("업로드 분석 결과 CSV", r.to_csv(index=False).encode("utf-8-sig"),
                                   "netadlab_upload_results.csv", "text/csv")
    with t3:
        ev = flows[flows.role == "eval"]
        start = st.selectbox("시작값으로 불러올 실험 흐름", ev.flow_id.tolist(),
                             format_func=lambda f: f"{f} ({GK[ev.loc[ev.flow_id == f, 'group'].iloc[0]]})")
        base = ev[ev.flow_id == start].iloc[0]
        with st.form("manual"):
            cols = st.columns(3)
            vals = {}
            for i, k in enumerate(A.FEATURES):
                with cols[i % 3]:
                    is_ratio = FEAT_KO[k][2] == "0~1"
                    vals[k] = st.number_input(f"{FEAT_KO[k][0]} ({k})", min_value=0.0,
                                              max_value=1.0 if is_ratio else None,
                                              value=float(base[k]), format="%.6f", key=f"in_{start}_{k}")
            go_ = st.form_submit_button("이상 점수 계산", type="primary")
        if go_:
            d = pd.DataFrame([vals])
            d.insert(0, "flow_id", "MANUAL")
            r = A.score_new(R["model"], d, R["threshold_supp"]).iloc[0]
            col = "#FF6B6B" if r["판정_기본"] == "이상" else "#2EE6C5"
            st.markdown(f"<div class='kcard'><div class='lbl'>decision_function 점수</div>"
                        f"<div class='val' style='color:{col}'>{r.if_decision:+.4f} → {r['판정_기본']}</div>"
                        f"<div class='sub'>기본 임계값 0 기준 · 보조 임계값({R['threshold_supp']:+.3f}) 기준: {r['판정_보조']}</div></div>",
                        unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════
# 4. 임계값 · 성능 비교
# ══════════════════════════════════════════════════════════
def metric_row(name, m):
    return dict(구분=name, 정확도=m["accuracy"], 정밀도=m["precision"], 재현율=m["recall"], F1=m["f1"],
                오탐률=m["fpr"], TN=m["TN"], FP=m["FP"], FN=m["FN"], TP=m["TP"])


def page_threshold():
    hero("THRESHOLD & PERFORMANCE", "임계값 · 성능 비교",
         "기본 임계값(contamination='auto')과 학습 데이터 기반 보조 임계값 비교")
    note("임계값은 <b>평가 데이터에 맞춰 자동 최적화하지 않습니다</b>. 기본 임계값은 scikit-learn 기본값(decision=0), "
         "보조 임계값은 <b>정상 학습 데이터 점수의 하위 5%</b>로만 정합니다. 평가 정답 라벨은 지표 계산에만 쓰입니다.")
    s_web = R["summary"]
    rows = []
    so = orig.get("summary")
    if so:
        cmo = so["confusion_matrix"]
        rows.append(metric_row("원래 실험 · 기본", dict(so, TN=cmo["TN"], FP=cmo["FP"], FN=cmo["FN"], TP=cmo["TP"])))
        if "supplementary" in so:
            rows.append(metric_row("원래 실험 · 보조", so["supplementary"]))
    cmw = s_web["confusion_matrix"]
    rows.append(metric_row("웹앱 재계산 · 기본", dict(s_web, TN=cmw["TN"], FP=cmw["FP"], FN=cmw["FN"], TP=cmw["TP"])))
    rows.append(metric_row("웹앱 재계산 · 보조", s_web["supplementary"]))
    t = pd.DataFrame(rows)
    for c in ["정확도", "정밀도", "재현율", "F1", "오탐률"]:
        t[c] = t[c].map(lambda x: "-" if x is None else f"{x*100:.1f}%")
    st.markdown("### 지표 비교 " + badge("orig") + badge("web"), unsafe_allow_html=True)
    show_df(t)

    # 원래 vs 재계산 일치 여부
    if "results" in orig:
        mo = orig["results"].merge(pd.concat([R["train"], R["eval"]])[["flow_id", "if_decision", "pred_anomaly"]],
                                   on="flow_id", suffixes=("_orig", "_web"))
        diff = float((mo.if_decision_orig - mo.if_decision_web).abs().max())
        agree = float((mo.pred_anomaly_orig == mo.pred_anomaly_web).mean())
        import sklearn
        o_ver = meta.get("original_environment", {}).get("scikit_learn", "?")
        msg = (f"원래 실험(scikit-learn {o_ver})과 웹앱 재계산(scikit-learn {sklearn.__version__})의 "
               f"이상 점수 최대 차이 {diff:.2e}, 판정 일치율 {agree*100:.1f}%.")
        if diff < 1e-9:
            note("✅ " + msg + " 같은 데이터·같은 설정으로 결과가 재현되었습니다.")
        else:
            note("ℹ️ " + msg + " 라이브러리 버전·플랫폼 차이로 값이 조금 다를 수 있으며, 연구 결과는 원래 실험 값을 기준으로 합니다.", "warn")

    st.markdown("### 혼동행렬 " + badge("web"), unsafe_allow_html=True)
    c1, c2 = st.columns(2)
    with c1:
        show_fig(CH.confusion(R["cm"], "기본 임계값 (decision < 0)"), "cm1")
    with c2:
        show_fig(CH.confusion(R["cm_supp"], f"보조 임계값 (decision < {R['threshold_supp']:+.4f})"), "cm2")
    pg = s_web["per_group"]
    show_fig(CH.rate_bars({g: v["anomaly_rate"] for g, v in pg.items()},
                          {g: v["anomaly_rate_supplementary"] for g, v in pg.items()},
                          {g: v["n"] for g, v in pg.items()}), "rates")
    cards([("기본 임계값", "0.0000", "decision_function 기준 (score_samples < offset_)"),
           ("보조 임계값", f"{R['threshold_supp']:+.4f}", "학습 점수 하위 5%"),
           ("학습 데이터 이상 판정률 (기본)", pct(s_web["train_self_anomaly_rate"]), "정상인데 이상으로 본 비율"),
           ("학습 데이터 이상 판정률 (보조)", pct(s_web["supplementary"]["train_self_anomaly_rate"]), "설계상 약 5%")])

    st.markdown("### 오탐지 · 미탐지 사례 " + badge("web"), unsafe_allow_html=True)
    basis = st.radio("판정 기준", ["기본 임계값", "보조 임계값"], horizontal=True)
    col = "pred_anomaly" if basis == "기본 임계값" else "pred_anomaly_supp"
    e = R["eval"]
    fp = e[(e.label == 0) & (e[col] == 1)]
    fn = e[(e.label == 1) & (e[col] == 0)]
    c1, c2 = st.columns(2)
    keep = ["flow_id", "group", "if_decision", "duration", "max_iat", "pkt_count", "rst_ratio", "total_payload"]
    with c1:
        st.markdown(f"**오탐지 (정상인데 이상)** — {len(fp)}건")
        show_df(fp[keep].assign(group=fp.group.map(GK)).round(5), height=300)
    with c2:
        st.markdown(f"**미탐지 (장애인데 정상)** — {len(fn)}건")
        show_df(fn[keep].assign(group=fn.group.map(GK)).round(5), height=300)
    if "results" in orig:
        with st.expander("원래 실험의 오탐지 · 미탐지 사례 (기본 임계값)"):
            o = orig["results"]
            o = o[o.role == "eval"]
            show_df(o[((o.label == 0) & (o.pred_anomaly == 1)) | ((o.label == 1) & (o.pred_anomaly == 0))])


# ══════════════════════════════════════════════════════════
# 5. 트러블슈팅
# ══════════════════════════════════════════════════════════
def page_trouble():
    hero("TROUBLESHOOTING", "트러블슈팅 지원", "이상 탐지 결과에 대한 규칙 기반 원인 후보와 판단 근거")
    c1, c2 = st.columns(2)
    with c1:
        note("<b>① 이상 탐지 (Isolation Forest)</b><br>“이 흐름은 정상 학습 데이터와 다르다”만 판단합니다. "
             "원인을 분류하지 않습니다.")
    with c2:
        note("<b>② 원인 후보 추정 (규칙 기반)</b><br>SYN-ACK·RST 유무, 요청→응답 대기시간, 재전송 비율 등 관찰값을 "
             "정상 학습 범위와 비교해 <b>가능성 있는 원인</b>을 제시합니다. 정답 라벨은 사용하지 않습니다.")
    note("⚠️ 원인 후보는 확정 진단이 아닙니다. 규칙은 <b>통제된 localhost 실험(단일 서버, 고정 크기 요청/응답)</b>에 맞춰 "
         "만들어져 실제 네트워크(방화벽, NAT, 무선 손실, 다양한 프로토콜)에서는 맞지 않을 수 있습니다.", "warn")
    basis = st.radio("이상 판정 기준", ["기본 임계값", "보조 임계값"], horizontal=True)
    col = "pred_anomaly" if basis == "기본 임계값" else "pred_anomaly_supp"
    e = R["eval"]
    an = e[e[col] == 1]
    if an.empty:
        st.success("이상으로 판정된 흐름이 없습니다.")
        return
    tdf = A.troubleshoot_rows(an, R["base"])
    tdf = tdf.merge(e[["flow_id", "group", "exp_order"]], on="flow_id")
    cnt = tdf.cause_candidates.value_counts().rename_axis("원인 후보").reset_index(name="흐름 수")
    st.markdown(f"### 원인 후보 집계 " + badge("web") + f" 이상 판정 {len(tdf)}건", unsafe_allow_html=True)
    show_df(cnt)
    with st.expander("사후 확인: 원인 후보 vs 실제 실험 조건 (규칙 평가용, 원인 추정에는 사용 안 함)"):
        ct = pd.crosstab(tdf.cause_candidates, tdf.group.map(GK))
        show_df(ct.reset_index())

    st.markdown("### 흐름별 상세 분석")
    fid = st.selectbox("이상 판정 흐름 선택", tdf.flow_id.tolist(),
                       format_func=lambda f: f"{f} · 점수 {tdf.loc[tdf.flow_id == f, 'if_decision'].iloc[0]:+.4f}")
    row = tdf[tdf.flow_id == fid].iloc[0]
    fr = e[e.flow_id == fid].iloc[0]
    cards([("이상 점수", f"{row.if_decision:+.4f}", "Isolation Forest"),
           ("핸드셰이크", "완료" if fr.synack_count > 0 else "미완료", f"SYN-ACK {int(fr.synack_count)}개"),
           ("RST", f"{int(fr.rst_count)}개", f"클라이언트 SYN {int(fr.client_syn_count)}회"),
           ("요청→응답 대기", "-" if pd.isna(fr.server_response_time) else f"{fr.server_response_time*1000:.1f} ms",
            f"정상 99% 상한 {R['base']['server_response_time']['p99']*1000:.1f} ms")])
    st.markdown("**원인 후보 (가능성)**")
    for c in row.cause_candidates.split(" | "):
        st.markdown(f"- {c}")
    if row.evidence:
        st.markdown("**판단 근거 (관찰값)**")
        for c in row.evidence.split(" | "):
            st.markdown(f"- {c}")
    c1, c2 = st.columns([1, 1])
    with c1:
        f = CH.zscore_bar(row.zscores)
        if f is not None:
            show_fig(f, "z")
    with c2:
        show_fig(CH.flow_ladder(packets[packets.flow_id == fid]), "tr_ladder")
    b = R["base"]
    comp = pd.DataFrame([{"특징": k, "이 흐름": fr[k], "정상 중앙값": b[k]["median"], "정상 1%": b[k]["p01"],
                          "정상 99%": b[k]["p99"]} for k in A.FEATURES + ["server_response_time", "mean_ack_rtt"]])
    show_df(comp.round(6))
    if "troubleshooting" in orig:
        with st.expander("원래 실험의 트러블슈팅 보고서 " ):
            show_df(orig["troubleshooting"])


# ══════════════════════════════════════════════════════════
# 6. 원리 · 연구 정보
# ══════════════════════════════════════════════════════════
def page_theory():
    hero("THEORY & RESEARCH", "원리 · 연구 정보", "TCP/IP, 패킷 캡처, Isolation Forest, 실험 설계와 한계")
    t = st.tabs(["TCP/IP 4계층", "Wireshark · TShark", "Isolation Forest", "특징 변수 13개", "모델 · 임계값",
                 "실험 설계", "한계", "참고문헌"])
    with t[0]:
        show_df(pd.DataFrame({
            "계층": ["4. 응용 계층", "3. 전송 계층", "2. 인터넷 계층", "1. 네트워크 접근 계층"],
            "역할": ["프로그램 간 데이터 의미 (요청/응답)", "프로세스 간 신뢰성 있는 전달, 포트, 연결 관리",
                   "IP 주소로 목적지까지 경로 지정", "실제 물리/링크 전송 (이더넷, Wi-Fi)"],
            "이 실험에서": ["256B 요청 → 1024B 응답, 서버 처리 지연(C집단)", "TCP 3-way handshake, ACK, FIN, RST, 재전송",
                        "127.0.0.1 (loopback) → 외부로 나가지 않음", "Npcap Loopback Adapter 로 가상 캡처"],
        }))
        st.markdown("""
**TCP 연결 과정**
- 연결: `SYN` → `SYN, ACK` → `ACK` (3-way handshake)
- 데이터: 요청(PSH, ACK) → 응답(PSH, ACK), 받은 쪽은 ACK
- 종료: `FIN` ↔ `ACK` (양쪽)
- 거부: 서비스가 없는 포트에 SYN 을 보내면 OS 가 `RST, ACK` 로 응답 → **B집단**
- 응답 지연: 연결·전송은 정상이고, 서버 프로그램이 응답을 늦게 보냄 → **C집단** (네트워크 지연·손실 아님)
""")
    with t[1]:
        st.markdown("""
- **Wireshark**: 네트워크 패킷을 캡처하고 계층별로 해석해 보여주는 오픈소스 분석 도구 (GUI).
- **TShark**: Wireshark 의 명령줄(CLI) 버전. 자동화·스크립트에 적합. 이 연구에서는 `-i`(인터페이스), `-f`(캡처 필터),
  `-w`(PCAPNG 저장), `-T fields -e 필드명`(CSV 추출)을 사용.
- **Npcap**: Windows 에서 패킷 캡처를 가능하게 하는 드라이버. *Loopback Adapter* 로 127.0.0.1 통신도 캡처.
- **PCAPNG**: 캡처 원본을 저장하는 표준 파일 형식.
- **Wireshark 분석 필드**: `tcp.analysis.retransmission`(재전송 추정), `tcp.analysis.ack_rtt`(데이터→ACK 왕복 시간)는
  패킷 자체 값이 아니라 Wireshark 가 흐름을 분석해 붙이는 값이라, 해당 패킷에만 존재합니다 (그 외에는 빈 값).
""")
    with t[2]:
        st.markdown("""
**핵심 아이디어**: 이상한 데이터는 *수가 적고 다르기* 때문에, 무작위로 특징과 분할값을 골라 데이터를 계속 나누면
정상 데이터보다 **더 빨리(적은 분할로) 고립**된다.

1. 학습 데이터에서 일부 표본을 뽑아 무작위 분할로 이진 트리(iTree)를 만든다 (100개).
2. 어떤 데이터가 고립될 때까지의 **경로 길이 h(x)** 를 트리마다 잰다.
3. 평균 경로 길이를 정규화해 이상 점수를 만든다.
""")
        st.latex(r"s(x,n)=2^{-\frac{E[h(x)]}{c(n)}},\quad c(n)=2H(n-1)-\frac{2(n-1)}{n}")
        st.markdown("""
- s 가 1 에 가까우면 이상, 0.5 보다 많이 작으면 정상.
- scikit-learn: `score_samples = -s`, `decision_function = score_samples - offset_`.
  `contamination='auto'` 이면 `offset_ = -0.5` → **decision < 0 ⇔ s > 0.5 ⇔ 이상**.
- **비지도 학습**: 정답 라벨 없이 정상 데이터의 분포만 학습. 장애 종류를 '분류'하지 않는다.
- 학습 범위 밖의 값(예: 정상에서 항상 0이던 RST 비율이 0.5)은 학습 데이터에 그 특징의 분할이 없으면
  그 특징만으로는 고립되지 않을 수 있다 → 다른 특징(패킷 수, 페이로드 등)의 차이로 고립된다.
""")
    with t[3]:
        show_df(pd.DataFrame({"변수": A.FEATURES, "이름": [FEAT_KO[k][0] for k in A.FEATURES],
                              "정의": [FEAT_KO[k][1] for k in A.FEATURES], "단위": [FEAT_KO[k][2] for k in A.FEATURES]}))
        st.caption("제외: 집단명, 정답 라벨, 실험 번호, tcp.stream 번호, IP, 포트, 서버 지연 설정값 (정답 간접 노출 방지). "
                   "ack_rtt 평균·요청→응답 대기시간은 트러블슈팅 규칙에만 사용.")
    with t[4]:
        show_df(pd.DataFrame({
            "항목": ["모델", "n_estimators", "random_state", "contamination", "학습 데이터", "평가 데이터",
                   "기본 임계값", "보조 임계값", "임계값 최적화"],
            "값": ["IsolationForest (scikit-learn)", "100", "42", "'auto'", "정상 TCP 통신 100회",
                  "A 정상 50 · B 연결 실패 50 · C 응답 지연 50",
                  "decision_function < 0", f"학습 점수 하위 {C.SUPPLEMENTARY_TRAIN_PERCENTILE}% ({R['threshold_supp']:+.4f})",
                  "하지 않음 (평가 라벨 미사용)"],
        }))
        note("보조 임계값을 둔 이유: contamination='auto' 의 기준(s=0.5)은 정상 통신 모양이 거의 같을 때 "
             "정상 점수들이 그 근처에 몰려 오탐이 많아질 수 있습니다. 그래서 학습 데이터만으로 정한 기준을 "
             "‘보조 결과’로 함께 보고하며, 주 결과는 기본 임계값입니다.")
    with t[5]:
        cfg = orig.get("config", {})
        st.markdown("""
| 집단 | 횟수 | 방법 |
|---|---|---|
| 학습(정상) | 100 | 요청 256B → 서버 처리 5~30ms(무작위) → 응답 1024B |
| A 정상 | 50 | 학습과 같은 조건, 별도 데이터 |
| B 연결 실패 | 50 | 서비스가 실행되지 않은 포트로 connect → OS 가 RST 로 거부 |
| C 응답 지연 | 50 | 요청·응답 크기 동일, 서버 프로그램이 응답 전 400~1200ms 추가 대기 |

- 실험 1회 = TCP 연결 시도 1회 = 1개 흐름. 클라이언트 출발 포트를 로그에 기록해 패킷 흐름과 실험 조건을 정확히 매칭.
- 집단별로 캡처 파일을 분리하고, 실험 횟수와 캡처된 흐름 수의 일치를 자동 검증.
""")
        if "validation" in orig:
            st.markdown("**원래 실험 검증 결과** " + badge("orig"), unsafe_allow_html=True)
            show_df(orig["validation"])
        if cfg.get("rationale"):
            with st.expander("모든 설정값의 근거 (원래 실험 기록)"):
                show_df(pd.DataFrame({"항목": list(cfg["rationale"].keys()), "근거": list(cfg["rationale"].values())}))
    with t[6]:
        st.markdown("""
1. **통제된 localhost 환경**: 실제 네트워크의 지연·손실·혼잡·다양한 프로토콜이 없다. 결과를 실제 망에 그대로 일반화할 수 없다.
2. **장애 유형 2가지만 재현**: 연결 거부와 서비스 응답 지연만 다뤘다. 패킷 손실, 대역폭 부족, DNS 장애 등은 포함하지 않았다.
3. **고정된 요청/응답 크기**: 정상 통신 모양이 거의 같아 Isolation Forest 의 기본 임계값에서 오탐이 많아질 수 있다.
4. **순차 실행**: 집단을 순서대로 실행해 시간에 따른 컴퓨터 상태 변화가 섞일 수 있다.
5. **OS 특성**: Windows 는 거부된 연결에 SYN 을 재시도하는 등 OS 마다 패킷 모양이 다르다.
6. **규칙 기반 원인 추정**: 이 실험에 맞춘 규칙이라 다른 환경에서는 원인 후보가 틀릴 수 있으며 확정 진단이 아니다.
7. **표본 수**: 학습 100, 평가 150으로 작아 지표의 신뢰구간이 넓다.
""")
    with t[7]:
        st.markdown("""
- Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation Forest. *Proc. IEEE ICDM 2008*, 413–422.
- Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2012). Isolation-based anomaly detection. *ACM TKDD*, 6(1), 1–39.
- Pedregosa, F. et al. (2011). Scikit-learn: Machine Learning in Python. *JMLR*, 12, 2825–2830.
- Chandola, V., Banerjee, A., & Kumar, V. (2009). Anomaly detection: A survey. *ACM Computing Surveys*, 41(3), 1–58.
- Eddy, W. (Ed.) (2022). *RFC 9293: Transmission Control Protocol (TCP)*. IETF.
- Braden, R. (Ed.) (1989). *RFC 1122: Requirements for Internet Hosts – Communication Layers*. IETF.
- Wireshark Foundation. *Wireshark User's Guide* 및 *tshark(1) manual page*. https://www.wireshark.org/docs/
- Nmap Project. *Npcap Reference Guide*. https://npcap.com/guide/
- scikit-learn developers. *sklearn.ensemble.IsolationForest* 문서. https://scikit-learn.org/
- Nielsen, J. (1993). *Usability Engineering* (응답 시간 0.1초/1초/10초 기준). Academic Press.
""")
    st.caption("NET-AD LAB · 고등학교 AI 영재학급 탐구 · 원래 실험(netad_project)과 웹앱(net-ad-lab)은 별도로 개발되었습니다.")


{"대시보드": page_dashboard, "패킷 분석": page_packets, "머신러닝 이상 탐지": page_ml,
 "임계값 · 성능 비교": page_threshold, "트러블슈팅 지원": page_trouble, "원리 · 연구 정보": page_theory}[page]()
