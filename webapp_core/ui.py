"""공통 UI: CSS, 카드, 버전 호환 표시 함수"""
import streamlit as st

CSS = """
<style>
@import url('https://cdn.jsdelivr.net/gh/orioncactus/pretendard@v1.3.9/dist/web/static/pretendard.min.css');
html, body, [class*="css"], .stMarkdown, .stText, button, input, textarea, select {
  font-family: Pretendard, 'Noto Sans KR', 'Malgun Gothic', sans-serif !important;
}
.block-container {padding-top: 2.2rem; max-width: 1280px;}
.hero {border: 1px solid #2D343C; border-radius: 14px; padding: 22px 26px; margin-bottom: 18px;
  background: linear-gradient(135deg, #1E2329 0%, #16191D 60%, #12302B 100%);}
.hero .tag {color:#2EE6C5; font-size: 12px; letter-spacing: 2px; font-weight: 700;}
.hero h1 {color:#E6EDF3; font-size: 30px; margin: 6px 0 4px 0; font-weight: 800;}
.hero p {color:#8B949E; margin: 0; font-size: 14px;}
.kcard {border:1px solid #2D343C; border-radius:12px; padding:14px 16px; background:#1E2329; height:100%;}
.kcard .lbl {color:#8B949E; font-size:12px;}
.kcard .val {color:#E6EDF3; font-size:26px; font-weight:800; line-height:1.3;}
.kcard .sub {color:#2EE6C5; font-size:12px;}
.badge {display:inline-block; padding:2px 10px; border-radius:999px; font-size:12px; font-weight:700; margin-right:6px;}
.b-orig {background:#12302B; color:#2EE6C5; border:1px solid #2EE6C5;}
.b-web {background:#2A2140; color:#B392F0; border:1px solid #B392F0;}
.b-warn {background:#3A2A12; color:#F5A524; border:1px solid #F5A524;}
.note {border-left: 3px solid #2EE6C5; background:#1E2329; padding:10px 14px; border-radius:6px;
  color:#C9D1D9; font-size:14px; margin: 8px 0 14px 0;}
.note.warn {border-left-color:#F5A524;}
.note.red {border-left-color:#FF6B6B;}
h2, h3 {color:#E6EDF3;}
[data-testid="stSidebar"] {background:#12151A; border-right:1px solid #2D343C;}
@media (max-width: 640px) {
  .hero h1 {font-size: 22px;}
  .kcard .val {font-size: 20px;}
  .block-container {padding-left: 0.8rem; padding-right: 0.8rem;}
}
</style>
"""


def inject_css():
    st.markdown(CSS, unsafe_allow_html=True)


def hero(tag, title, desc):
    st.markdown(f'<div class="hero"><div class="tag">{tag}</div><h1>{title}</h1><p>{desc}</p></div>',
                unsafe_allow_html=True)


def cards(items, per_row=4):
    """items: [(라벨, 값, 보조설명)]"""
    for i in range(0, len(items), per_row):
        cols = st.columns(per_row)
        for c, (lbl, val, sub) in zip(cols, items[i:i + per_row]):
            c.markdown(f'<div class="kcard"><div class="lbl">{lbl}</div><div class="val">{val}</div>'
                       f'<div class="sub">{sub}</div></div>', unsafe_allow_html=True)
        st.write("")


def note(text, kind=""):
    st.markdown(f'<div class="note {kind}">{text}</div>', unsafe_allow_html=True)


def badge(kind):
    m = {"orig": ('b-orig', '원래 실험 결과 (Windows 본 실험)'),
         "web": ('b-web', '웹앱 재계산 결과'),
         "warn": ('b-warn', '참고용')}
    cls, txt = m[kind]
    return f'<span class="badge {cls}">{txt}</span>'


def show_df(df, height=None, **kw):
    """Streamlit 버전 차이를 흡수 (width='stretch' ↔ use_container_width)"""
    args = dict(hide_index=True, **kw)
    if height:
        args["height"] = height
    try:
        st.dataframe(df, width="stretch", **args)
    except Exception:  # 구버전
        st.dataframe(df, use_container_width=True, **args)


def show_fig(fig, key=None):
    cfg = {"displaylogo": False, "responsive": True}
    try:
        st.plotly_chart(fig, width="stretch", config=cfg, key=key)
    except Exception:
        st.plotly_chart(fig, use_container_width=True, config=cfg, key=key)
