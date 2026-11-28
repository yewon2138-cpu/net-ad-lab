"""보고서용 고해상도 PNG 그래프 (한글 폰트 자동 설정)"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
import numpy as np
import os

KOREAN_FONTS = ["Malgun Gothic", "맑은 고딕", "AppleGothic", "NanumGothic",
                "Noto Sans CJK KR", "Noto Sans KR", "Noto Sans CJK JP", "Noto Serif CJK KR"]
GROUP_COLORS = {"TRAIN": "#9AA5B1", "A_normal": "#2E7D32", "B_fail": "#C62828", "C_delay": "#EF6C00"}
GROUP_KO = {"TRAIN": "학습(정상)", "A_normal": "A 정상", "B_fail": "B 연결 실패", "C_delay": "C 응답 지연"}
DPI = 300


def setup_korean_font():
    names = {f.name for f in font_manager.fontManager.ttflist}
    for n in KOREAN_FONTS:
        if n in names:
            plt.rcParams["font.family"] = n
            plt.rcParams["axes.unicode_minus"] = False
            return n
    plt.rcParams["axes.unicode_minus"] = False
    print("[경고] 한글 폰트를 찾지 못했습니다. 그래프 한글이 깨질 수 있습니다.")
    return None


def _save(fig, out_dir, name):
    path = os.path.join(out_dir, name)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI, bbox_inches="tight")
    plt.close(fig)
    return path


def plot_feature_comparison(allres, out_dir, order):
    feats = [("pkt_count", "전체 패킷 수 (개)"), ("duration", "통신 지속 시간 (초)"),
             ("max_iat", "최대 패킷 간격 (초)"), ("rst_ratio", "RST 비율"),
             ("retrans_ratio", "재전송 의심 비율"), ("total_payload", "TCP 페이로드 합계 (바이트)")]
    fig, axes = plt.subplots(2, 3, figsize=(15, 8.5))
    for ax, (f, lab) in zip(axes.ravel(), feats):
        m = [allres.loc[allres.group == g, f].mean() for g in order]
        s = [allres.loc[allres.group == g, f].std(ddof=0) for g in order]
        ax.bar([GROUP_KO[g] for g in order], m, yerr=s, capsize=4,
               color=[GROUP_COLORS[g] for g in order], edgecolor="black", linewidth=0.5)
        ax.set_title(lab, fontsize=12)
        ax.set_ylabel(lab)
        ax.tick_params(axis="x", labelsize=9)
        ax.grid(axis="y", alpha=0.3)
    fig.suptitle("집단별 주요 특징 비교 (막대=평균, 오차막대=표준편차)", fontsize=15)
    return _save(fig, out_dir, "fig1_feature_comparison.png")


def summary_pct(summary):
    import re
    m = re.search(r"하위 (\d+)%", summary["supplementary"]["description"])
    return m.group(1) if m else "?"


def plot_score_distribution(allres, out_dir, order, summary):
    fig, ax = plt.subplots(figsize=(10, 6))
    data = [allres.loc[allres.group == g, "if_decision"].to_numpy() for g in order]
    ax.boxplot(data, widths=0.5, showfliers=False)
    rng = np.random.default_rng(0)  # 점 겹침 방지용 가로 흔들기(표시용)
    for i, (g, d) in enumerate(zip(order, data), start=1):
        ax.scatter(i + rng.uniform(-0.15, 0.15, len(d)), d, s=14, alpha=0.7,
                   color=GROUP_COLORS[g], edgecolor="none")
    ax.set_xticks(range(1, len(order) + 1), [GROUP_KO[g] for g in order])
    ax.axhline(0, color="red", ls="--", lw=1.2, label="주 판정 기준 0 (contamination='auto')")
    thr = summary["supplementary"]["threshold"]
    ax.axhline(thr, color="purple", ls=":", lw=1.2,
               label=f"보조 기준 {thr:+.3f} (학습 점수 하위 {summary_pct(summary)}%)")
    ax.set_xlabel("실험 집단")
    ax.set_ylabel("decision_function 점수 (낮을수록 이상)")
    ax.set_title("집단별 이상 탐지 점수 분포")
    ax.legend(loc="lower left")
    ax.grid(axis="y", alpha=0.3)
    return _save(fig, out_dir, "fig2_score_distribution.png")


def plot_confusion(cm, out_dir):
    fig, ax = plt.subplots(figsize=(6, 5.2))
    ax.imshow(cm, cmap="Blues")
    labels = ["정상(0)", "장애(1)"]
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center", fontsize=20,
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks([0, 1], ["정상 판정", "이상 판정"])
    ax.set_yticks([0, 1], labels)
    ax.set_xlabel("모델 예측")
    ax.set_ylabel("실제 조건")
    ax.set_title("혼동행렬 (평가 데이터: A 정상 vs B+C 장애)")
    return _save(fig, out_dir, "fig3_confusion_matrix.png")


def plot_detection_rate(summary, out_dir):
    pg = summary["per_group"]
    names = [g for g in ["A_normal", "B_fail", "C_delay"] if g in pg]
    vals = [pg[g]["anomaly_rate"] * 100 for g in names]
    xt = ["A 정상\n(오탐률)" if g == "A_normal" else GROUP_KO[g] + "\n(탐지율)" for g in names]
    sv = [pg[g]["anomaly_rate_supplementary"] * 100 for g in names]
    fig, ax = plt.subplots(figsize=(9, 5.5))
    x = np.arange(len(names))
    w = 0.38
    bars = ax.bar(x - w / 2, vals, w, color=[GROUP_COLORS[g] for g in names], edgecolor="black",
                  label="주 결과 (contamination='auto')")
    bars2 = ax.bar(x + w / 2, sv, w, color=[GROUP_COLORS[g] for g in names], edgecolor="black",
                   hatch="//", alpha=0.55, label="보조 결과 (학습 기반 임계값)")
    for b_, v, g in zip(bars, vals, names):
        ax.text(b_.get_x() + b_.get_width() / 2, v + 1.5, f"{v:.1f}%\n({pg[g]['predicted_anomaly']}/{pg[g]['n']})",
                ha="center", fontsize=10)
    for b_, v in zip(bars2, sv):
        ax.text(b_.get_x() + b_.get_width() / 2, v + 1.5, f"{v:.1f}%", ha="center", fontsize=9)
    ax.set_xticks(x, xt)
    ax.legend(loc="upper left", fontsize=9)
    ax.set_ylim(0, 125)
    ax.set_ylabel("이상으로 판정된 비율 (%)")
    ax.set_xlabel("평가 집단")
    ax.set_title("장애 유형별 탐지율 및 정상 집단 오탐률")
    ax.grid(axis="y", alpha=0.3)
    return _save(fig, out_dir, "fig4_detection_rate.png")


def plot_sequence(allres, out_dir, order):
    fig, ax = plt.subplots(figsize=(14, 5.5))
    for g in order:
        d = allres[allres.group == g]
        normal = d[d.pred_anomaly == 0]
        anom = d[d.pred_anomaly == 1]
        ax.scatter(normal.exp_order, normal.if_decision, s=18, color=GROUP_COLORS[g],
                   marker="o", label=f"{GROUP_KO[g]} - 정상 판정")
        ax.scatter(anom.exp_order, anom.if_decision, s=34, color=GROUP_COLORS[g],
                   marker="x", label=f"{GROUP_KO[g]} - 이상 판정")
    ax.axhline(0, color="red", ls="--", lw=1)
    ax.set_xlabel("실험 순서 (연결 시도 번호, 1~전체)")
    ax.set_ylabel("decision_function 점수 (0 미만 = 이상)")
    ax.set_title("실험 순서별 이상 탐지 결과 (o=정상 판정, x=이상 판정)")
    ax.legend(ncol=4, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.15))
    ax.grid(alpha=0.3)
    return _save(fig, out_dir, "fig5_sequence_results.png")


def make_all(allres, cm, summary, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    font = setup_korean_font()
    order = [g for g in ["TRAIN", "A_normal", "B_fail", "C_delay"] if g in set(allres.group)]
    paths = [plot_feature_comparison(allres, out_dir, order),
             plot_score_distribution(allres, out_dir, order, summary),
             plot_confusion(cm, out_dir),
             plot_detection_rate(summary, out_dir),
             plot_sequence(allres, out_dir, order)]
    return paths, font
