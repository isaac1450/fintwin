"""
AI-FR03-02: 단계 JSON → SVG 변환 서비스
취약 단계(is_vulnerable=True)는 붉은 계열로 강조된다.
"""
from base64 import b64encode
from typing import List
from app.schemas.svg import AttackStage

# 디자인 토큰 — 다크 네이비 테마 (#0f172a 배경 기준)
COLORS = {
    "page_bg":      "#0f172a",   # 페이지 배경
    "normal_bg":    "#1e293b",   # 카드 표면
    "normal_border":"#334155",   # 카드 테두리
    "normal_text":  "#f1f5f9",   # 메인 텍스트 (밝은 흰색)
    "normal_sub":   "#94a3b8",   # 보조 텍스트
    "vuln_bg":      "#7f1d1d",   # 취약 카드 배경 (다크 레드)
    "vuln_border":  "#ef4444",   # 취약 카드 테두리
    "vuln_text":    "#fecaca",   # 취약 카드 텍스트
    "vuln_accent":  "#ef4444",   # 취약 강조색
    "arrow":        "#64748b",   # 화살표
    "top_normal":   "#3b82f6",   # 일반 카드 상단 선
    "font": "IBM Plex Sans KR, IBM Plex Sans, sans-serif",
}

STAGE_WIDTH = 160
STAGE_HEIGHT = 90
STAGE_GAP = 32
ARROW_SIZE = 16
PADDING_X = 40
PADDING_Y = 48
LABEL_HEIGHT = 20


def render_svg(stages: List[AttackStage]) -> bytes:
    """AttackStage 목록을 SVG bytes로 변환한다."""
    n = len(stages)
    total_width = PADDING_X * 2 + n * STAGE_WIDTH + (n - 1) * (STAGE_GAP + ARROW_SIZE)
    total_height = PADDING_Y * 2 + LABEL_HEIGHT + STAGE_HEIGHT + 24

    elements = []
    elements.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="{total_height}" '
        f'font-family="{COLORS["font"]}" role="img" aria-label="공격 단계 흐름도">'
    )

    # 전체 배경 (다크 테마)
    elements.append(
        f'<rect width="{total_width}" height="{total_height}" fill="{COLORS["page_bg"]}"/>'
    )

    # 제목
    elements.append(
        f'<text x="{total_width // 2}" y="28" text-anchor="middle" '
        f'font-size="14" font-weight="600" fill="{COLORS["normal_text"]}">공격 단계 흐름도</text>'
    )

    # 구분선
    elements.append(
        f'<line x1="{PADDING_X}" y1="36" x2="{total_width - PADDING_X}" y2="36" '
        f'stroke="{COLORS["normal_border"]}" stroke-width="1"/>'
    )

    for i, stage in enumerate(stages):
        x = PADDING_X + i * (STAGE_WIDTH + STAGE_GAP + ARROW_SIZE)
        y = PADDING_Y + LABEL_HEIGHT

        bg = COLORS["vuln_bg"] if stage.is_vulnerable else COLORS["normal_bg"]
        text_color = COLORS["vuln_text"] if stage.is_vulnerable else COLORS["normal_text"]
        sub_color = COLORS["vuln_text"] if stage.is_vulnerable else COLORS["normal_sub"]
        border_color = COLORS["vuln_border"] if stage.is_vulnerable else COLORS["normal_border"]
        top_line_color = COLORS["vuln_accent"] if stage.is_vulnerable else COLORS["top_normal"]

        # 상단 2px 강조선
        elements.append(
            f'<line x1="{x}" y1="{y}" x2="{x + STAGE_WIDTH}" y2="{y}" '
            f'stroke="{top_line_color}" stroke-width="2"/>'
        )

        # 카드 박스
        elements.append(
            f'<rect x="{x}" y="{y + 2}" width="{STAGE_WIDTH}" height="{STAGE_HEIGHT}" '
            f'fill="{bg}" stroke="{border_color}" stroke-width="1"/>'
        )

        # 단계 번호
        elements.append(
            f'<text x="{x + 10}" y="{y + 20}" font-size="11" font-weight="400" fill="{sub_color}">'
            f'STEP {stage.step}</text>'
        )

        # 단계 제목
        title_lines = _wrap_text(stage.title, 18)
        for li, line in enumerate(title_lines[:2]):
            elements.append(
                f'<text x="{x + 10}" y="{y + 36 + li * 16}" font-size="13" font-weight="600" fill="{text_color}">'
                f'{_escape(line)}</text>'
            )

        # 단계 설명 (최대 2줄)
        desc_lines = _wrap_text(stage.description, 20)
        for li, line in enumerate(desc_lines[:2]):
            elements.append(
                f'<text x="{x + 10}" y="{y + 68 + li * 13}" font-size="11" font-weight="400" fill="{sub_color}">'
                f'{_escape(line)}</text>'
            )

        # 접근성 텍스트
        if stage.is_vulnerable:
            elements.append(
                f'<title>취약 지점: {_escape(stage.title)}</title>'
            )

        # 화살표 (마지막 단계 제외)
        if i < n - 1:
            ax = x + STAGE_WIDTH + 4
            ay_mid = y + 2 + STAGE_HEIGHT // 2
            elements.append(
                f'<line x1="{ax}" y1="{ay_mid}" x2="{ax + STAGE_GAP + ARROW_SIZE - 8}" y2="{ay_mid}" '
                f'stroke="{COLORS["arrow"]}" stroke-width="1.5"/>'
            )
            # 화살촉
            tip_x = ax + STAGE_GAP + ARROW_SIZE - 8
            elements.append(
                f'<polygon points="{tip_x},{ay_mid} {tip_x - 7},{ay_mid - 5} {tip_x - 7},{ay_mid + 5}" '
                f'fill="{COLORS["arrow"]}"/>'
            )

    elements.append("</svg>")
    svg_str = "\n".join(elements)
    return svg_str.encode("utf-8")


def render_svg_b64(stages: List[AttackStage]) -> str:
    """SVG를 base64 문자열로 반환한다."""
    return b64encode(render_svg(stages)).decode("utf-8")


def _wrap_text(text: str, max_chars: int) -> List[str]:
    """긴 텍스트를 max_chars 단위로 줄 분리한다."""
    words = text.split()
    lines, current = [], ""
    for word in words:
        if len(current) + len(word) + 1 <= max_chars:
            current = f"{current} {word}".strip()
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [text[:max_chars]]


def _escape(text: str) -> str:
    """SVG 텍스트 이스케이프 처리."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
