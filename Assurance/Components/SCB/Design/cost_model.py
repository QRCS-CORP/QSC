"""Exact source-derived public cost arithmetic, not a hardness proof."""
import json
import sys
from pathlib import Path


def main():
    rows = []
    for mib in range(1, 129):
        b = mib * (1 << 20)
        lines = b // 64
        lanes = b // (1 << 18)
        per_lane = lines // lanes
        # Mapping j*per_lane+i is a bijection over the rectangle:
        # division/remainder by per_lane is the inverse, so all lines occur once.
        if not (per_lane == 4096 and lines == lanes*per_lane and (lines-1)*64+64 == b):
            raise AssertionError('Traversal arithmetic mismatch')
        for width in (4, 8):
            peak = b + lines*width
            if peak > (1 << (8*width))-1:
                raise AssertionError('Allocation sizes not representable')
            rows.append(dict(memory_mib=mib, size_t_bytes=width, workspace_bytes=b, index_bytes=lines*width, peak_explicit_heap_bytes=peak, cache_lines=lines, lanes=lanes, workspace_hash_bytes_per_iteration=b*lanes, iteration_metadata_bytes=16*lines))
    out=Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=True)
    (out/'cost-model.json').write_text(json.dumps(dict(status='recomputed', scope='all 128 public memory-cost values; 32/64-bit size_t; allocation arithmetic and index bijection; no measured timing or memory-hardness claim', records=rows),indent=2)+'\n')
    print('QSA-SCB-DES-001: 256 cost rows recomputed; traversal rectangle and allocation bounds checked')


if __name__=='__main__':
    main()
