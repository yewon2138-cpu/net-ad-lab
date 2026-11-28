"""Plotly 인터랙티브 그래프 (차콜·민트 다크 테마)"""
import numpy as np
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots

from .analysis import GROUP_KO

MINT = "#2EE6C5"
BG = "#16191D"
PANEL = "#1E2329"
GRID = "#2D343C"
TEXT = "#E6EDF3"
MUTED = "#8B949E"
GROUP_COLORS = {"TRAIN": "#8B949E", "A_normal": "#2EE6C5", "B_fail": "#FF6B6B", "C_delay": "#F5A524"}
FONT = "Pretendard, 'Noto Sans KR', 'Malgun Gothic', sans-serif"


def _style(fig, title=None, height=420):
    fig.update_layout(
        title=dict(text=title, font=dict(size=16, color=TEXT)) if title else None,
        paper_bgcolor=PANEL, plot_bgcolor=PANEL, height=height,
        font=dict(family=FONT, color=TEXT, size=12),
        margin=dict(l=50, r=20, t=60 if title else 30, b=50),
        legend=dict(bgcolor="rgba(0,0,0,0)", orientation="h", y=-0.2),
        hoverlabel=dict(bgcolor=BG, font=dict(family=FONT)),
    )
    fig.update_xaxes(gridcolor=GRID, zerolinecolor=GRID)
    fig.update_yaxes(gridcolor=GRID, zerolinecolor=GRID)
    return fig


def group_feature_bars(flows, feats):
    """feats: [(열, 한글명)] → 집단별 평균±표준편차"""
    n = len(feats)
    cols = 3 if n >= 3 else n
    rows = int(np.ceil(n / cols))
    fig = make_subplots(rows=rows, cols=cols, subplot_titles=[k for _, k in feats],
                        vertical_spacing=0.18, horizontal_spacing=0.08)
    groups = [g for g in GROUP_COLORS if g in set(flows.group)]
    for i, (f, _) in enumerate(feats):
        st = flows.groupby("group")[f].agg(["mean", "std"]).reindex(groups)
        fig.add_trace(go.Bar(x=[GROUP_KO[g] for g in groups], y=st["mean"],
                             error_y=dict(type="data", array=st["std"].fillna(0), color=MUTED),
                             marker_color=[GROUP_COLORS[g] for g in groups], showlegend=False,
                             hovertemplate="%{x}<br>평균 %{y:.4g}<extra></extra>"),
                      row=i // cols + 1, col=i % cols + 1)
    for a in fig.layout.annotations:
        a.font = dict(size=12, color=TEXT)
    return _style(fig, None, height=300 * rows)


def score_box(df, thr_supp=None, title="집단별 이상 점수 분포 (decision_function, 낮을수록 이상)"):
    fig = go.Figure()
    for g in [g for g in GROUP_COLORS if g in set(df.group)]:
        d = df[df.group == g]
        fig.add_trace(go.Box(y=d["if_decision"], name=GROUP_KO[g], marker_color=GROUP_COLORS[g],
                             boxpoints="all", jitter=0.4, pointpos=0, marker=dict(size=5, opacity=0.7),
                             customdata=d[["flow_id"]].to_numpy(), hovertemplate="%{customdata[0]}<br>점수 %{y:.4f}<extra></extra>"))
    fig.add_hline(y=0, line=dict(color="#FF6B6B", dash="dash"), annotation_text="기본 임계값 0",
                  annotation_font_color="#FF6B6B")
    if thr_supp is not None:
        fig.add_hline(y=thr_supp, line=dict(color="#B392F0", dash="dot"),
                      annotation_text=f"보조 임계값 {thr_supp:+.3f}", annotation_position="bottom right",
                      annotation_font_color="#B392F0")
    fig.update_yaxes(title="decision_function 점수")
    return _style(fig, title, 460)


def confusion(cm, title):
    labels_x = ["정상 판정", "이상 판정"]
    labels_y = ["실제 정상(A)", "실제 장애(B+C)"]
    fig = go.Figure(go.Heatmap(z=cm, x=labels_x, y=labels_y, colorscale=[[0, PANEL], [1, MINT]],
                               showscale=False, text=cm, texttemplate="%{text}",
                               textfont=dict(size=26, color=TEXT), hovertemplate="%{y} / %{x}: %{z}<extra></extra>"))
    fig.update_yaxes(autorange="reversed")
    return _style(fig, title, 340)


def rate_bars(rates_auto, rates_supp, ns):
    """rates_*: {group: 비율}"""
    groups = [g for g in ["A_normal", "B_fail", "C_delay"] if g in rates_auto]
    xt = [("A 정상 (오탐률)" if g == "A_normal" else GROUP_KO[g] + " (탐지율)") for g in groups]
    fig = go.Figure()
    fig.add_trace(go.Bar(x=xt, y=[rates_auto[g] * 100 for g in groups], name="기본 임계값 (contamination='auto')",
                         marker_color=MINT, text=[f"{rates_auto[g]*100:.1f}%" for g in groups], textposition="outside"))
    fig.add_trace(go.Bar(x=xt, y=[rates_supp[g] * 100 for g in groups], name="보조 임계값 (학습 하위 5%)",
                         marker_color="#B392F0", text=[f"{rates_supp[g]*100:.1f}%" for g in groups], textposition="outside"))
    fig.update_layout(barmode="group")
    fig.update_yaxes(title="이상 판정 비율 (%)", range=[0, 115])
    return _style(fig, "집단별 탐지율 및 오탐률", 420)


def sequence(df, thr_supp=None):
    fig = go.Figure()
    for g in [g for g in GROUP_COLORS if g in set(df.group)]:
        for flag, sym, nm in [(0, "circle", "정상 판정"), (1, "x", "이상 판정")]:
            d = df[(df.group == g) & (df.pred_anomaly == flag)]
            if len(d):
                fig.add_trace(go.Scatter(x=d.exp_order, y=d.if_decision, mode="markers",
                                         name=f"{GROUP_KO[g]} · {nm}",
                                         marker=dict(color=GROUP_COLORS[g], symbol=sym, size=8 if flag else 6),
                                         customdata=d[["flow_id"]].to_numpy(),
                                         hovertemplate="%{customdata[0]} (순서 %{x})<br>점수 %{y:.4f}<extra></extra>"))
    fig.add_hline(y=0, line=dict(color="#FF6B6B", dash="dash"))
    if thr_supp is not None:
        fig.add_hline(y=thr_supp, line=dict(color="#B392F0", dash="dot"))
    fig.update_xaxes(title="실험 순서")
    fig.update_yaxes(title="decision_function 점수")
    return _style(fig, "실험 순서별 이상 탐지 결과 (o 정상 판정 · x 이상 판정)", 440)


def flag_composition(packets):
    rows = []
    for g in [g for g in GROUP_COLORS if g in set(packets.group)]:
        d = packets[packets.group == g]
        nflow = d.flow_id.nunique()
        for f, nm in [("syn", "SYN"), ("ack", "ACK"), ("psh", "PSH"), ("fin", "FIN"), ("rst", "RST"), ("retrans", "재전송")]:
            rows.append(dict(group=GROUP_KO[g], flag=nm, per_flow=d[f].sum() / max(nflow, 1)))
    t = pd.DataFrame(rows)
    fig = go.Figure()
    pal = {"SYN": "#58A6FF", "ACK": MINT, "PSH": "#B392F0", "FIN": "#8B949E", "RST": "#FF6B6B", "재전송": "#F5A524"}
    for f in pal:
        d = t[t.flag == f]
        fig.add_trace(go.Bar(x=d.group, y=d.per_flow, name=f, marker_color=pal[f],
                             hovertemplate="%{x}<br>" + f + " 흐름당 %{y:.2f}개<extra></extra>"))
    fig.update_layout(barmode="group")
    fig.update_yaxes(title="흐름 1개당 평균 패킷 수")
    return _style(fig, "집단별 TCP 플래그 구성 (흐름당 평균)", 420)


def flow_ladder(pk):
    """한 흐름의 패킷 타임라인 (방향별)"""
    pk = pk.sort_values("pkt_no")
    y = np.where(pk["direction"].str.startswith("클라이언트"), 1, 0)
    colors = np.where(pk["rst"] == 1, "#FF6B6B", np.where(pk["tcp_len"] > 0, "#B392F0", MINT))
    fig = go.Figure(go.Scatter(
        x=pk["t_in_flow"] * 1000, y=y, mode="markers+text", text=pk["flags"], textposition="top center",
        marker=dict(size=12, color=colors, line=dict(width=1, color=BG)),
        customdata=np.stack([pk["pkt_no"], pk["frame_len"], pk["tcp_len"], pk["iat"] * 1000], axis=1),
        hovertemplate="#%{customdata[0]} %{text}<br>시각 %{x:.3f}ms<br>길이 %{customdata[1]}B · 페이로드 %{customdata[2]}B"
                      "<br>이전 패킷과 간격 %{customdata[3]:.3f}ms<extra></extra>"))
    fig.update_yaxes(tickvals=[0, 1], ticktext=["서버→클라이언트", "클라이언트→서버"], range=[-0.6, 1.6])
    fig.update_xaxes(title="흐름 시작 후 시간 (ms)")
    return _style(fig, "패킷 타임라인 (보라=데이터, 빨강=RST, 민트=제어)", 320)


def dist_compare(flows, col, label, log=False):
    fig = go.Figure()
    for g in [g for g in GROUP_COLORS if g in set(flows.group)]:
        fig.add_trace(go.Box(x=flows.loc[flows.group == g, col], name=GROUP_KO[g], marker_color=GROUP_COLORS[g],
                             boxpoints="outliers", orientation="h"))
    fig.update_xaxes(title=label, type="log" if log else "linear")
    return _style(fig, f"집단별 {label} 분포", 360)


def zscore_bar(zs):
    items = sorted(((k, v) for k, v in zs.items() if v == v), key=lambda x: abs(x[1]), reverse=True)
    if not items:
        return None
    k, v = zip(*items)
    vv = np.clip(v, -50, 50)
    fig = go.Figure(go.Bar(x=list(vv), y=list(k), orientation="h",
                           marker_color=[("#FF6B6B" if abs(x) >= 3 else MINT) for x in vv],
                           customdata=list(v), hovertemplate="%{y}: z=%{customdata:+.2f}<extra></extra>"))
    fig.add_vline(x=3, line=dict(color=MUTED, dash="dot"))
    fig.add_vline(x=-3, line=dict(color=MUTED, dash="dot"))
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(title="정상 학습 데이터 대비 robust z (±50에서 자름)")
    return _style(fig, "정상 기준 대비 벗어난 정도", 80 + 28 * len(k))
