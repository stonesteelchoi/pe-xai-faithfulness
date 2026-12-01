r"""PSA 위치 지시 데모 엔진: PE 파일 1개 -> 악성 판정 + 모델 주목 영역 보고서.

기존 PSA-XAI 자산(interval-binned-v1 표현, 학습된 ResNet-18 체크포인트, Grad-CAM,
PeAtlas 구조 지도)을 파일 한 개 단위의 추론으로 묶는다. 새 학습은 하지 않는다.

    파일 바이트 -> 224x224 이미지 -> 악성 확률 -> Grad-CAM -> 파일 오프셋 -> PE 섹션

입력 파일은 바이트로만 읽는다. 실행, import, 에뮬레이션, 디스어셈블은 하지 않는다.

    .\.venv\Scripts\python.exe scripts\psa_locate_demo.py ^
        --input      D:\secure-malware-data\psa\pe-machine-learning-dataset\samples\<sample_id> ^
        --checkpoint D:\secure-malware-data\psa\runs\c8_retrain_20260924\seed42_imagenet_bs512\best.pt ^
        --outdir     D:\secure-malware-data\psa\demo\<sample_id>

--checkpoint 를 여러 번 주면 확률과 Grad-CAM을 평균하고 시드 간 일치도를 함께 보고한다.

출력(--outdir): report.html, result.json, byte_image.png, cam_overlay.png,
structure_map.png, file_strip.png. 이미지는 악성코드 파생물이므로 저장소에 커밋하지 않는다
(SECURITY.md). 표시용 바이트 이미지는 16단계로 양자화해 원본 바이트를 복원할 수 없게 하고,
PNG에는 ua_sahi_mal_sensitive 표식을 넣는다. 보고서에는 원본 바이트를 싣지 않는다.

해석 범위: 지도는 "모델 주목 영역"(Grad-CAM이 악성 점수를 귀속시킨 위치, 동결 프로토콜의
model_attributed_region)이다. 악성 코드의 실제 위치(true_malicious_code_region)나 악성 판정의
증거(malicious_decision_evidence)로 쓰지 않는다. 이 데이터셋은 메타데이터만으로 AUROC 0.95가
나오므로 주목 영역이 수집 편향을 반영할 수 있다. Grad-CAM 원 해상도는 7x7이라 한 칸이 파일의
약 1/49이다. 보고서의 "단일 파일 점검"은
psa_perturb.py 의 주 조건(구조 조건부 재표집 채움, 구조 매칭 무작위 대조군)을 이 파일 하나에
적용한 관찰값이며, 통계 검정이 아니고 동결 프로토콜의 판정을 대체하지 않는다.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import io
import json
import sys
from bisect import bisect_right
from datetime import datetime
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ua_sahi_mal.kisa_xai.representation import (  # noqa: E402
    PIXELS,
    SIDE,
    encode_interval_binned,
    select_source_bytes_by_budget,
)
from ua_sahi_mal.kisa_xai.structure import (  # noqa: E402
    REGIONS,
    build_p2_structure_map,
    build_structure_map,
    build_unknown_structure_map,
    structure_cam_mass,
)
from ua_sahi_mal.peatlas.atlas import PeAtlas  # noqa: E402

ENGINE_VERSION = "psa-locate-demo-v1"
TARGET_LAYER = "layer4.1"          # 동결 프로토콜 xai.target_layer 와 동일
MALICIOUS = 1
UPSAMPLING = {"method": "bilinear", "align_corners": False}
SENSITIVE_PNG_MARKER = "ua_sahi_mal_sensitive"
SECTION_REGIONS = ("executable_sections", "non_executable_sections", "resource_like_sections")
REGION_KO = {
    "dos_and_pe_headers": "헤더", "executable_sections": "실행 섹션",
    "non_executable_sections": "비실행 섹션", "resource_like_sections": "리소스 섹션",
    "certificate_table": "인증서 테이블", "overlay": "오버레이", "unknown": "미분류",
}
REGION_RGB = {
    "dos_and_pe_headers": (76, 120, 168), "executable_sections": (228, 87, 86),
    "non_executable_sections": (84, 162, 75), "resource_like_sections": (238, 202, 59),
    "certificate_table": (178, 121, 162), "overlay": (245, 133, 24), "unknown": (157, 157, 157),
}
OUTLINE_RGB = (0, 200, 255)
CHECK_FILL = "structure_conditioned_resampling"          # 동결 프로토콜 xai.fills.primary
CHECK_CONTROL = "structure_matched_random_20_repeats"    # 동결 프로토콜 주 대조군
CHECK_MAX_BYTES = 64 * 1024 * 1024


# ------------------------------------------------------------------------- model
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_models(paths: list[Path], device: str) -> list[dict]:
    import torch
    from psa_train import build_model

    models = []
    for path in paths:
        checkpoint = torch.load(path, map_location="cpu", weights_only=True)
        if checkpoint.get("arch") != "resnet18" or checkpoint.get("input") != [1, SIDE, SIDE]:
            raise ValueError(f"지원하지 않는 체크포인트: {path}")
        model = build_model("random", device)
        model.load_state_dict(checkpoint["model"])
        model.eval()
        models.append({"model": model, "seed": checkpoint.get("seed"), "path": str(path),
                       "sha256": sha256_file(path)})
    return models


def resolve_layer(model):
    layer = model
    for part in TARGET_LAYER.split("."):
        layer = layer[int(part)] if part.isdigit() else getattr(layer, part)
    return layer


def score(models: list[dict], rasters: np.ndarray, device: str) -> tuple[np.ndarray, np.ndarray]:
    """모델 평균 (악성 확률, 악성 logit). rasters: (n, PIXELS) float32, 값 범위 [0, 255]."""
    import torch

    batch = torch.from_numpy(np.ascontiguousarray(rasters, dtype=np.float32) / 255.0)
    batch = batch.view(-1, 1, SIDE, SIDE).to(device)
    probs, logits = [], []
    with torch.no_grad():
        for entry in models:
            out = entry["model"](batch).float()
            probs.append(torch.softmax(out, dim=1)[:, MALICIOUS].cpu().numpy())
            logits.append(out[:, MALICIOUS].cpu().numpy())
    return np.mean(probs, axis=0), np.mean(logits, axis=0)


def softmax_malicious(logits: list[float]) -> float:
    z = np.asarray(logits, dtype=np.float64)
    z = np.exp(z - z.max())
    return float(z[MALICIOUS] / z.sum())


# --------------------------------------------------------------------- structure
def structure_for(data: bytes):
    """(구조 지도, 주의 문구). 해석 실패 시 표본을 버리지 않고 전체를 미분류로 둔다."""
    try:
        return build_p2_structure_map(data), None
    except ImportError:
        note = "pefile 미설치: pefile 교차검증 없이 PeAtlas 결과만 사용"
    except Exception as error:  # noqa: BLE001 - 시연에서는 어떤 파서 오류도 보고서로 남긴다
        return (build_unknown_structure_map(data, "demo_parse_failure"),
                f"PE 구조 해석 실패({type(error).__name__}): 전체를 미분류로 처리")
    try:
        return build_structure_map(data), note
    except Exception as error:  # noqa: BLE001
        return (build_unknown_structure_map(data, "demo_parse_failure"),
                f"PE 구조 해석 실패({type(error).__name__}): 전체를 미분류로 처리")


def named_segments(data: bytes, structure) -> list[dict]:
    """구조 지도의 span을 섹션 경계에서 나누고 섹션 이름을 붙인다(파일 오프셋 순)."""
    try:
        sections = PeAtlas.from_bytes(data).layout.sections
    except Exception:  # noqa: BLE001
        sections = ()
    segments = []
    for span in structure.spans:
        if span.region not in SECTION_REGIONS:
            segments.append({"start": span.start, "end": span.end, "region": span.region, "name": ""})
            continue
        cuts = {span.start, span.end}
        for section in sections:
            if section.has_raw:
                for bound in (section.raw_offset, section.raw_offset + section.mapped_raw_size):
                    if span.start < bound < span.end:
                        cuts.add(bound)
        ordered = sorted(cuts)
        for start, end in zip(ordered, ordered[1:], strict=False):
            owners = [s for s in sections
                      if s.has_raw and s.raw_offset <= start < s.raw_offset + s.mapped_raw_size]
            name = owners[0].name if len(owners) == 1 else ""
            segments.append({"start": start, "end": end, "region": span.region,
                             "name": name or "(이름 없음)"})
    return segments


def interval_mass(flat: np.ndarray, imap, start: int, end: int) -> float:
    """structure_cam_mass 와 같은 규칙: 픽셀 점수를 바이트 겹침 비율로 배분."""
    first = int(np.searchsorted(imap.ends, start, side="right"))
    last = int(np.searchsorted(imap.starts, end, side="left"))
    starts, ends = imap.starts[first:last], imap.ends[first:last]
    overlap = np.maximum(0, np.minimum(ends, end) - np.maximum(starts, start))
    return float(np.sum(flat[first:last] * overlap / (ends - starts)))


def selected_bytes_in(selection, start: int, end: int) -> int:
    return sum(max(0, min(iv.end, end) - max(iv.start, start)) for iv in selection.intervals)


# ---------------------------------------------------------------------- analysis
def quick_check(models, data: bytes, selection, structure, device, repeats: int, seed: int) -> dict:
    """삭제/보존 점검. psa_perturb.py 의 주 조건을 그대로 호출해 바이트 단위로 수행한다."""
    try:
        from psa_perturb import control_offsets, offsets, perturbed_raster, raster_cache, region_ids
    except ImportError as error:
        return {"skipped": f"psa_perturb 를 불러오지 못함({error.name})"}
    size = len(data)
    if size > CHECK_MAX_BYTES:
        return {"skipped": f"파일이 {CHECK_MAX_BYTES // 2**20} MiB보다 커서 생략"}
    cam_offsets = offsets([[iv.start, iv.end] for iv in selection.intervals], size)
    regions = region_ids([{"start": s.start, "end": s.end, "region": s.region}
                          for s in structure.spans], size)
    cache = raster_cache(data, SIDE)
    rasters = [encode_interval_binned(data)[0].reshape(-1)]
    for repeat in range(repeats):
        control = control_offsets(CHECK_CONTROL, data, len(cam_offsets),
                                  np.random.default_rng([seed, repeat, 0]), cam_offsets, regions)
        for chosen in (cam_offsets, control):
            for mode in ("deletion", "keep_only"):
                rng = np.random.default_rng([seed, repeat, 1])   # 주목/대조군이 같은 채움 난수 사용
                rasters.append(perturbed_raster(data, chosen, mode, CHECK_FILL, rng, regions,
                                                (5, 5), SIDE, cache=cache).reshape(-1))
    probs, logits = score(models, np.stack(rasters).astype(np.float32), device)
    p, z = probs[1:].reshape(repeats, 4).mean(axis=0), logits[1:].reshape(repeats, 4).mean(axis=0)
    return {
        "skipped": None, "fill": CHECK_FILL, "control": CHECK_CONTROL, "unit": "source_bytes",
        "changed_bytes_on_deletion": int(len(cam_offsets)), "repeats": repeats, "random_seed": seed,
        "original": {"p": float(probs[0]), "logit": float(logits[0])},
        "delete_cam": {"p": float(p[0]), "logit": float(z[0])},
        "keep_cam": {"p": float(p[1]), "logit": float(z[1])},
        "delete_control": {"p": float(p[2]), "logit": float(z[2])},
        "keep_control": {"p": float(p[3]), "logit": float(z[3])},
    }


def analyze(data: bytes, models: list[dict], device: str, budget: float, top_k: int,
            repeats: int, seed: int, run_check: bool) -> dict:
    from psa_gradcam import gradcam
    from psa_train import preprocess_raster

    raster, imap = encode_interval_binned(data)
    image = preprocess_raster(raster).unsqueeze(0).to(device)
    per_model, cams, pixel_sets = [], [], []
    for entry in models:
        logits, cam = gradcam(entry["model"], resolve_layer(entry["model"]), image, MALICIOUS,
                              (SIDE, SIDE), UPSAMPLING)
        own = select_source_bytes_by_budget(cam, imap, budget)
        pixel_sets.append(set(own.selected_pixels))
        cams.append(cam.astype(np.float64))
        per_model.append({"seed": entry["seed"], "checkpoint": entry["path"],
                          "checkpoint_sha256": entry["sha256"],
                          "malicious_logit": float(logits[MALICIOUS]),
                          "benign_logit": float(logits[1 - MALICIOUS]),
                          "p_malicious": softmax_malicious(logits), "cam_empty": own.cam_empty})
    cam = np.mean(cams, axis=0)
    if cam.max() > 0:
        cam = cam / cam.max()
    flat = cam.reshape(-1)
    selection = select_source_bytes_by_budget(cam, imap, budget)

    agreement = None
    if len(pixel_sets) > 1:
        ious = []
        for i in range(len(pixel_sets)):
            for j in range(i + 1, len(pixel_sets)):
                union = pixel_sets[i] | pixel_sets[j]
                ious.append(len(pixel_sets[i] & pixel_sets[j]) / len(union) if union else 1.0)
        agreement = float(np.mean(ious))

    structure, structure_note = structure_for(data)
    masses = structure_cam_mass(cam, imap, structure)
    total_mass = float(flat.sum())
    region_bytes = structure.to_dict()["region_bytes"]
    regions = []
    for region in REGIONS:
        if region_bytes[region] == 0:
            continue
        byte_share = region_bytes[region] / imap.file_size
        mass_share = masses[region] / total_mass if total_mass > 0 else 0.0
        regions.append({"region": region, "bytes": region_bytes[region], "byte_share": byte_share,
                        "cam_mass_share": mass_share,
                        "concentration": mass_share / byte_share if byte_share > 0 else None})

    segments = named_segments(data, structure)
    for segment in segments:
        length = segment["end"] - segment["start"]
        mass = interval_mass(flat, imap, segment["start"], segment["end"])
        mass_share = mass / total_mass if total_mass > 0 else 0.0
        picked = selected_bytes_in(selection, segment["start"], segment["end"])
        segment.update({
            "bytes": length, "byte_share": length / imap.file_size, "cam_mass_share": mass_share,
            "concentration": mass_share / (length / imap.file_size),
            "selected_bytes": picked,
            "selected_share_of_selection": picked / selection.achieved_bytes if selection.achieved_bytes else 0.0,
        })

    segment_starts = [s["start"] for s in segments]
    ranges = []
    for interval in selection.intervals:
        first = int(np.searchsorted(imap.ends, interval.start, side="right"))
        last = int(np.searchsorted(imap.starts, interval.end, side="left"))
        owner = segments[bisect_right(segment_starts, interval.start) - 1]
        ranges.append({"start": interval.start, "end": interval.end,
                       "length": interval.end - interval.start,
                       "mean_score": float(flat[first:last].mean()),
                       "region": owner["region"], "name": owner["name"],
                       "crosses_boundary": interval.end > owner["end"]})
    ranges.sort(key=lambda r: (-r["mean_score"], r["start"]))

    check = None
    if run_check and not selection.cam_empty:
        check = quick_check(models, data, selection, structure, device, repeats, seed)

    p_mean = float(np.mean([m["p_malicious"] for m in per_model]))
    result = {
        "engine": ENGINE_VERSION, "target_layer": TARGET_LAYER,
        "file": {"size": imap.file_size, "sha256": hashlib.sha256(data).hexdigest(),
                 "representation_policy": imap.policy, "max_bytes_per_pixel": imap.max_pixel_length},
        "verdict": {"p_malicious": p_mean, "label": "malicious" if p_mean >= 0.5 else "benign",
                    "models": per_model, "seed_agreement_iou": agreement},
        "attention": {"budget": selection.to_dict(), "regions": regions, "segments": segments,
                      "top_ranges": ranges[:top_k], "range_count": len(ranges)},
        "structure": {"note": structure_note, "warnings": list(structure.warnings),
                      "pe_parsed": not any(w.startswith("conservative_unknown_v1:demo_parse_failure")
                                           for w in structure.warnings)},
        "quick_check": check,
    }
    arrays = {"raster": np.asarray(raster), "cam": cam, "imap": imap, "structure": structure,
              "selected": np.asarray(selection.selected_pixels, dtype=np.int64)}
    return result, arrays


# --------------------------------------------------------------------- rendering
def png_bytes(array: np.ndarray, scale: int = 1) -> bytes:
    from PIL import Image, PngImagePlugin

    image = Image.fromarray(array)
    if scale != 1:
        image = image.resize((image.width * scale, image.height * scale), Image.NEAREST)
    info = PngImagePlugin.PngInfo()
    info.add_text(SENSITIVE_PNG_MARKER, "true")
    info.add_text("ua_sahi_mal_notice",
                  "Sensitive derived artifact; do not commit or redistribute without review.")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", pnginfo=info)
    return buffer.getvalue()


def outline(mask: np.ndarray) -> np.ndarray:
    """선택 영역의 경계 픽셀(4-이웃 중 하나라도 비선택)."""
    padded = np.pad(mask, 1, constant_values=False)
    inner = padded[:-2, 1:-1] & padded[2:, 1:-1] & padded[1:-1, :-2] & padded[1:-1, 2:]
    return mask & ~inner


def ramp(values: np.ndarray, stops: list[tuple[float, tuple[int, int, int]]]) -> np.ndarray:
    """0..1 값을 색 정지점 사이 선형 보간으로 RGB에 대응."""
    positions = [p for p, _ in stops]
    channels = [np.interp(values, positions, [c[k] for _, c in stops]) for k in range(3)]
    return np.stack(channels, axis=-1)


def render_images(arrays: dict) -> dict[str, bytes]:
    raster, cam, imap = arrays["raster"], arrays["cam"], arrays["imap"]
    structure = arrays["structure"]
    mask = np.zeros(PIXELS, dtype=bool)
    mask[arrays["selected"]] = True
    mask2d = mask.reshape(SIDE, SIDE)
    edge = outline(mask2d)

    # 표시용 회색조는 16단계로 양자화(원본 바이트 복원 방지)
    gray = (np.floor(np.clip(raster, 0, 255) / 16.0) * 16 + 8).astype(np.uint8)
    gray_rgb = np.repeat(gray[:, :, None], 3, axis=2)

    heat = ramp(cam, [(0.0, (255, 221, 87)), (0.5, (245, 133, 24)), (1.0, (214, 39, 40))])
    alpha = (np.clip(cam, 0, 1) ** 0.8 * 0.78)[:, :, None]
    overlay = (gray_rgb * (1 - alpha) + heat * alpha).astype(np.uint8)
    overlay[edge] = OUTLINE_RGB

    span_starts = np.asarray([s.start for s in structure.spans], dtype=np.int64)
    midpoints = (imap.starts + imap.ends - 1) // 2
    span_index = np.searchsorted(span_starts, midpoints, side="right") - 1
    palette = np.asarray([REGION_RGB[s.region] for s in structure.spans], dtype=np.uint8)
    region_map = palette[span_index].reshape(SIDE, SIDE, 3).copy()
    region_map[edge] = (0, 0, 0)

    width, band, gap = 1000, 26, 4
    bounds = (np.arange(width + 1, dtype=np.int64) * PIXELS) // width
    column_cam = np.add.reduceat(cam.reshape(-1), bounds[:-1]) / np.diff(bounds)
    column_selected = np.add.reduceat(mask.astype(np.int64), bounds[:-1]) > 0
    column_region = palette[span_index[(bounds[:-1] + bounds[1:] - 1) // 2]]
    strip = np.full((band * 3 + gap * 2, width, 3), 255, dtype=np.uint8)
    strip[0:band] = ramp(np.clip(column_cam, 0, 1),
                         [(0.0, (245, 245, 245)), (0.5, (245, 133, 24)), (1.0, (179, 0, 0))]
                         ).astype(np.uint8)[None, :, :]
    strip[band + gap:band * 2 + gap] = column_region[None, :, :]
    strip[band * 2 + gap * 2:] = np.where(column_selected[:, None], np.asarray(OUTLINE_RGB),
                                          np.asarray((235, 235, 235))).astype(np.uint8)[None, :, :]
    return {"byte_image.png": png_bytes(gray, 3), "cam_overlay.png": png_bytes(overlay, 3),
            "structure_map.png": png_bytes(region_map, 3), "file_strip.png": png_bytes(strip)}


# ------------------------------------------------------------------------ report
def pct(value: float | None) -> str:
    return "–" if value is None else f"{value * 100:.1f}%"


def hexrange(start: int, end: int) -> str:
    return f"0x{start:08X} – 0x{end - 1:08X}"


def data_uri(png: bytes) -> str:
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


CSS = """
body{font-family:'Malgun Gothic','Apple SD Gothic Neo','Noto Sans KR',sans-serif;color:#1f2933;
margin:0;background:#f4f5f7;line-height:1.55}
main{max-width:1060px;margin:0 auto;padding:28px 28px 48px;background:#fff}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:34px 0 10px;padding-bottom:6px;
border-bottom:2px solid #1f2933}
.sub{color:#52606d;font-size:13px}.flow{display:flex;gap:8px;margin:18px 0 6px;flex-wrap:wrap}
.flow div{flex:1;min-width:150px;background:#eef2f7;border-radius:6px;padding:9px 11px;font-size:13px}
.flow b{display:block;font-size:12px;color:#52606d}
.verdict{display:flex;gap:18px;align-items:center;margin:14px 0;padding:16px 18px;border-radius:8px}
.verdict.mal{background:#fdecea;border-left:6px solid #d62728}
.verdict.ben{background:#e9f5ec;border-left:6px solid #2e8540}
.verdict .p{font-size:34px;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:6px}
th,td{padding:6px 9px;border-bottom:1px solid #e1e5ea;text-align:right;white-space:nowrap}
th{background:#f4f5f7;font-weight:600}td.l,th.l{text-align:left}td.mono{font-family:Consolas,monospace}
.meta td{border:0;padding:2px 9px 2px 0;text-align:left;white-space:normal}
.meta td:first-child{color:#52606d;width:130px}
.figs{display:flex;gap:14px;flex-wrap:wrap}.figs figure{margin:0;flex:1;min-width:260px}
.figs img{width:100%;image-rendering:pixelated;border:1px solid #cbd2d9}
figcaption{font-size:12.5px;color:#52606d;margin-top:4px}
.strip img{width:100%;border:1px solid #cbd2d9}.axis{display:flex;justify-content:space-between;
font:12px Consolas,monospace;color:#52606d}
.legend{font-size:12.5px;margin:8px 0}.legend span{display:inline-block;margin-right:14px}
.legend i{display:inline-block;width:12px;height:12px;margin-right:5px;vertical-align:-1px}
.bar{display:inline-block;height:9px;background:#d62728;vertical-align:middle;margin-left:6px}
.note{background:#fff8e1;border-left:5px solid #f0b429;padding:11px 14px;font-size:13px;margin-top:10px}
.small{font-size:12.5px;color:#52606d}
@media print{body{background:#fff}main{padding:0}}
"""


def build_report(result: dict, images: dict[str, bytes], label: str) -> str:
    esc = html.escape
    file, verdict, attention = result["file"], result["verdict"], result["attention"]
    budget, check = attention["budget"], result["quick_check"]
    malicious = verdict["label"] == "malicious"
    policy = (f"구간 평균(픽셀 1개 = 최대 {file['max_bytes_per_pixel']:,}바이트)"
              if file["representation_policy"] == "contiguous_interval_mean_pool"
              else "바이트 반복(파일이 50,176바이트보다 작음)")
    cell_bytes = file["size"] / 49

    model_rows = "".join(
        f"<tr><td class='l'>seed {esc(str(m['seed']))}</td><td>{pct(m['p_malicious'])}</td>"
        f"<td>{m['malicious_logit']:.3f}</td><td>{m['benign_logit']:.3f}</td>"
        f"<td class='l mono'>{esc(m['checkpoint_sha256'][:16])}…</td></tr>"
        for m in verdict["models"])
    agreement = ("" if verdict["seed_agreement_iou"] is None else
                 f"<p class='small'>시드 간 주목 영역 일치도(상위 {pct(budget['requested_fraction'])} "
                 f"픽셀 집합의 평균 IoU): <b>{verdict['seed_agreement_iou']:.2f}</b></p>")

    legend = "".join(
        f"<span><i style='background:rgb{REGION_RGB[r['region']]}'></i>{REGION_KO[r['region']]}</span>"
        for r in attention["regions"])

    segment_rows = ""
    for s in attention["segments"]:
        bar = int(round(min(s["cam_mass_share"], 1.0) * 120))
        name = f" <span class='mono'>{esc(s['name'])}</span>" if s["name"] else ""
        segment_rows += (
            f"<tr><td class='l'><i style='display:inline-block;width:10px;height:10px;"
            f"background:rgb{REGION_RGB[s['region']]};margin-right:6px'></i>"
            f"{REGION_KO[s['region']]}{name}</td>"
            f"<td class='mono'>{hexrange(s['start'], s['end'])}</td><td>{s['bytes']:,}</td>"
            f"<td>{pct(s['byte_share'])}</td>"
            f"<td>{pct(s['cam_mass_share'])}<span class='bar' style='width:{bar}px'></span></td>"
            f"<td>{s['concentration']:.2f}배</td><td>{s['selected_bytes']:,}</td>"
            f"<td>{pct(s['selected_share_of_selection'])}</td></tr>")

    if budget["cam_empty"]:
        range_block = "<p>양의 Grad-CAM 점수가 없어 주목 구간을 선택하지 못했습니다.</p>"
    else:
        range_rows = "".join(
            f"<tr><td>{i}</td><td class='mono'>{hexrange(r['start'], r['end'])}</td>"
            f"<td>{r['length']:,}</td><td>{r['mean_score']:.3f}</td>"
            f"<td class='l'>{REGION_KO[r['region']]} <span class='mono'>{esc(r['name'])}</span>"
            f"{' (경계 넘음)' if r['crosses_boundary'] else ''}</td></tr>"
            for i, r in enumerate(attention["top_ranges"], 1))
        range_block = (
            f"<p class='small'>파일의 상위 {pct(budget['requested_fraction'])} 바이트 예산으로 선택된 구간은 "
            f"총 {attention['range_count']:,}개({budget['achieved_bytes']:,}바이트)이며, 평균 점수가 높은 "
            f"{len(attention['top_ranges'])}개를 표시합니다. 이미지가 행 단위로 접혀 있어 2차원의 한 덩어리가 "
            f"파일에서는 일정 간격의 여러 구간으로 나타납니다.</p>"
            f"<table><tr><th>#</th><th>파일 오프셋</th><th>길이(바이트)</th><th>평균 점수</th>"
            f"<th class='l'>PE 영역</th></tr>{range_rows}</table>")

    if check is None:
        check_block = "<p class='small'>점검을 실행하지 않았습니다.</p>"
    elif check["skipped"]:
        check_block = f"<p class='small'>점검 생략: {esc(check['skipped'])}</p>"
    else:
        def cell(key: str) -> str:
            return f"{pct(check[key]['p'])} <span class='small'>(logit {check[key]['logit']:+.2f})</span>"

        def observe(subject: str, control: str, want_higher: bool) -> str:
            """표시한 확률로 비교하고, 확률이 포화되어 같으면 logit으로 비교한다."""
            a, b = check[subject], check[control]
            basis, delta = ("확률", a["p"] - b["p"]) if abs(a["p"] - b["p"]) >= 0.001 else (
                "확률은 같고 logit", a["logit"] - b["logit"])
            met = delta > 0 if want_higher else delta < 0
            word = ("높음" if met else "높지 않음") if want_higher else ("낮음" if met else "낮지 않음")
            return f"{basis} 기준으로 대조군보다 {word}"

        benign_note = ("" if malicious else
                       "<p class='small'>이 점검은 악성으로 판정된 파일을 전제로 설계되었습니다. 정상 판정 "
                       "파일에서는 채움 자체가 점수를 움직일 수 있어 참고용으로만 봅니다.</p>")
        check_block = (
            f"<table><tr><th class='l'>조작</th><th>주목 영역</th><th>구조 매칭 무작위 영역</th>"
            f"<th class='l'>관찰</th></tr>"
            f"<tr><td class='l'>원본</td><td>{cell('original')}</td><td>–</td>"
            f"<td class='l'>조작 전 악성 확률</td></tr>"
            f"<tr><td class='l'>이 영역만 남김</td><td>{cell('keep_cam')}</td><td>{cell('keep_control')}</td>"
            f"<td class='l'>남겼을 때 악성 점수가 {observe('keep_cam', 'keep_control', True)}</td></tr>"
            f"<tr><td class='l'>이 영역을 지움</td><td>{cell('delete_cam')}</td><td>{cell('delete_control')}</td>"
            f"<td class='l'>지웠을 때 악성 점수가 {observe('delete_cam', 'delete_control', False)}</td></tr>"
            f"</table>"
            f"<p class='small'>원본 바이트 {check['changed_bytes_on_deletion']:,}개(지움) 또는 그 나머지(남김)를 "
            f"같은 PE 영역의 바이트로 재표집해 채우고 이미지를 다시 만든 뒤 {check['repeats']}회 평균했습니다. "
            f"대조군은 PE 영역별 바이트 수를 맞춘 무작위 위치입니다. 논문 주 실험과 같은 채움·대조군 방식을 "
            f"이 파일 하나에 적용한 관찰값이며 통계 검정이 아닙니다.</p>{benign_note}")

    structure_note = (f"<p class='small'>구조 해석 참고: {esc(result['structure']['note'])}</p>"
                      if result["structure"]["note"] else "")
    verdict_class = "mal" if malicious else "ben"
    verdict_text = "악성으로 판정" if malicious else "정상으로 판정"
    scope_note = ("" if result["structure"]["pe_parsed"] else
                  "<div class='note'>PE 구조를 해석하지 못했습니다. 모델은 PE 파일로만 학습되었으므로 "
                  "이 파일의 판정과 위치는 학습 범위 밖의 값으로 보아야 합니다.</div>")
    target_note = ("" if malicious else
                   "<p class='small'>정상으로 판정된 파일입니다. 아래 지도는 그럼에도 악성 쪽으로 "
                   "점수를 올린 위치를 보여 줍니다.</p>")

    return f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PE 악성 판정 및 모델 주목 영역 보고서 – {esc(label)}</title><style>{CSS}</style></head><body><main>
<h1>PE 악성 판정 및 모델 주목 영역 보고서</h1>
<div class="sub">PSA 위치 지시 데모 엔진 ({esc(result['engine'])}) · 생성 {esc(result['generated_at'])}</div>
<div class="flow">
<div><b>① 이미지화</b>파일 전체를 224×224 회색조로 변환, 픽셀마다 파일 오프셋 구간 보존</div>
<div><b>② 판정</b>학습된 ResNet-18이 정상/악성 확률 산출</div>
<div><b>③ 주목 영역</b>Grad-CAM으로 악성 점수가 귀속된 픽셀 추출</div>
<div><b>④ 위치 환원</b>픽셀 → 파일 오프셋 → PE 섹션으로 되돌림</div></div>

<h2>1. 대상과 판정</h2>
<table class="meta">
<tr><td>대상</td><td>{esc(label)}</td></tr>
<tr><td>SHA-256</td><td style="font-family:Consolas,monospace">{esc(file['sha256'])}</td></tr>
<tr><td>크기</td><td>{file['size']:,}바이트</td></tr>
<tr><td>이미지 표현</td><td>{policy}</td></tr></table>
<div class="verdict {verdict_class}"><div class="p">{pct(verdict['p_malicious'])}</div>
<div><b>{verdict_text}</b><br>
<span class="small">악성 확률(모델 {len(verdict['models'])}개 평균), 기준 50%</span></div></div>
{scope_note}{target_note}
<table><tr><th class="l">모델</th><th>악성 확률</th><th>악성 logit</th><th>정상 logit</th>
<th class="l">체크포인트 SHA-256</th></tr>{model_rows}</table>{agreement}

<h2>2. 이미지에서 본 주목 영역</h2>
<div class="figs">
<figure><img src="{data_uri(images['byte_image.png'])}" alt="바이트 이미지">
<figcaption>바이트 이미지. 왼쪽 위가 파일 시작, 오른쪽 아래가 파일 끝(표시용 16단계 양자화).</figcaption></figure>
<figure><img src="{data_uri(images['cam_overlay.png'])}" alt="Grad-CAM 겹침">
<figcaption>Grad-CAM 겹침. 붉을수록 Grad-CAM 점수가 높음.
하늘색 선은 상위 {pct(budget['requested_fraction'])} 바이트 선택 경계.</figcaption></figure>
<figure><img src="{data_uri(images['structure_map.png'])}" alt="PE 구조 지도">
<figcaption>같은 좌표의 PE 구조 지도. 검은 선은 같은 선택 경계.</figcaption></figure></div>
<div class="legend">{legend}</div>

<h2>3. 파일 위치로 펼친 지도</h2>
<div class="strip"><img src="{data_uri(images['file_strip.png'])}" alt="파일 지도"></div>
<div class="axis"><span>0x00000000 (파일 시작)</span><span>0x{file['size'] - 1:08X} (파일 끝)</span></div>
<p class="small">위에서부터 Grad-CAM 강도, PE 영역, 선택된 구간(하늘색). 가로축은 파일 오프셋입니다.</p>

<h2>4. PE 영역별 주목 비중</h2>
<table><tr><th class="l">영역</th><th>파일 오프셋</th><th>바이트</th><th>파일 내 비중</th>
<th>주목 비중</th><th>집중도</th><th>선택 바이트</th><th>선택 중 비중</th></tr>{segment_rows}</table>
<p class="small">집중도 = 주목 비중 ÷ 파일 내 비중. 1배보다 크면 크기에 비해 주목이 몰린 영역입니다.</p>
{structure_note}

<h2>5. 주목 구간 상위 목록</h2>{range_block}

<h2>6. 단일 파일 점검: 이 영역이 판정을 좌우하는가</h2>{check_block}

<h2>7. 해석 범위</h2>
<div class="note">이 보고서의 위치는 <b>모델 주목 영역</b>(Grad-CAM이 악성 점수를 귀속시킨 위치)이며,
악성 코드가 실제로 들어 있는 위치의 정답도, 악성이라는 증거도 아닙니다. 모델은 파일 단위 정상/악성
라벨로만 학습되었고, 학습 데이터는 메타데이터만으로 AUROC 0.95가 나오므로 주목 영역이 컴파일 도구·시기
같은 수집 편향을 반영할 수 있습니다. Grad-CAM의 원 해상도는
7×7이므로 한 칸이 이 파일에서 약 {cell_bytes:,.0f}바이트에 해당하며, 섹션 수준의 지시로 읽어야 합니다.
이미지와 수치는 악성코드 파생물이므로 검토 없이 저장소에 올리거나 배포하지 않습니다.</div>
</main></body></html>
"""


# --------------------------------------------------------------------------- cli
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", type=Path, required=True, help="분석할 PE 파일(바이트로만 읽음)")
    parser.add_argument("--checkpoint", type=Path, action="append", required=True,
                        help="psa_train.py 체크포인트(best.pt). 여러 번 지정 가능")
    parser.add_argument("--outdir", type=Path, required=True, help="출력 폴더(저장소 밖 권장)")
    parser.add_argument("--label", help="보고서에 표시할 대상 이름(기본: 파일 이름)")
    parser.add_argument("--budget", type=float, default=0.10, help="선택할 고유 바이트 비율")
    parser.add_argument("--top-k", type=int, default=10, help="보고서에 표시할 구간 수")
    parser.add_argument("--repeats", type=int, default=20, help="단일 파일 점검 반복 수")
    parser.add_argument("--seed", type=int, default=0, help="단일 파일 점검 난수 시드")
    parser.add_argument("--no-check", action="store_true", help="삭제/보존 점검 생략")
    parser.add_argument("--device", default="auto")
    args = parser.parse_args()
    if args.repeats < 1 or args.top_k < 1:
        parser.error("--repeats 와 --top-k 는 1 이상이어야 합니다")

    import torch

    device = ("cuda" if torch.cuda.is_available() else "cpu") if args.device == "auto" else args.device
    data = args.input.read_bytes()
    if not data:
        parser.error("빈 파일은 분석할 수 없습니다")
    models = load_models(args.checkpoint, device)
    result, arrays = analyze(data, models, device, args.budget, args.top_k, args.repeats,
                             args.seed, not args.no_check)
    label = args.label or args.input.name
    result["label"] = label
    result["device"] = device
    result["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")

    images = render_images(arrays)
    args.outdir.mkdir(parents=True, exist_ok=True)
    for name, payload in images.items():
        (args.outdir / name).write_bytes(payload)
    (args.outdir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    (args.outdir / "report.html").write_text(build_report(result, images, label), encoding="utf-8")

    verdict = result["verdict"]
    budget = result["attention"]["budget"]
    print(f"{label}: 악성 확률 {verdict['p_malicious']:.4f} ({verdict['label']}), "
          f"선택 {budget['achieved_bytes']:,}/{result['file']['size']:,}바이트, "
          f"구간 {result['attention']['range_count']:,}개")
    print(f"보고서: {args.outdir / 'report.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
