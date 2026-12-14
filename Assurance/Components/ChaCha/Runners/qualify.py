"""Hosted native implementation qualification; no acceptance inference from CI."""
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path
from fixtures import generate

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[2]
SRC = ROOT / 'Source/QSC'
BASE = '8d2ed568276a8009cf4bea8181640ee149c71a46'
BACKENDS = {
    'scalar': (['-march=x86-64','-mno-avx','-mno-avx2','-mno-avx512f'], []),
    'avx': (['-mavx','-mno-avx2','-mno-avx512f'], ['avx']),
    'avx2': (['-mavx2','-mbmi2','-mno-avx512f'], ['avx2','bmi2']),
    'avx512': (['-mavx2','-mbmi2','-mavx512f','-mavx512bw','-mavx512dq','-mavx512vl'], ['avx2','bmi2','avx512f','avx512bw','avx512dq','avx512vl']),
    'arm': (['-march=armv8-a+simd'], ['asimd']),
    'arm-scalar': (['-march=armv8-a','-DQSC_SYSTEM_ARM_INTRINSICS_DISABLED'], [])}
EXPECTED = {'QSA-CHACHA-FUNC-001','QSA-CHACHA-FUNC-002','QSA-CHACHA-STATE-001','QSA-CHACHA-STATE-002','QSA-POLY1305-FUNC-001','QSA-POLY1305-FUNC-002','QSA-POLY1305-STATE-001','QSA-AEAD-FUNC-001-KAT','QSA-AEAD-FUNC-001','QSA-AEAD-FUNC-002','QSA-AEAD-STATE-001','QSA-AEAD-STATE-002'}


def main():
    if os.getenv('GITHUB_ACTIONS') != 'true':
        raise RuntimeError('Qualification runs on GitHub-hosted runners only')
    compiler, backend, dest = sys.argv[1:4]
    out = Path(dest).resolve()
    out.mkdir(parents=True, exist_ok=False)
    msvc = compiler == 'msvc'
    cc = 'cl' if msvc else {'gcc':'gcc-14','clang':'clang-18'}[compiler]
    flags, required = BACKENDS[backend]
    record = dict(campaign='QSA-16', source_commit=BASE, assurance_commit=os.getenv('GITHUB_SHA'), run_id=os.getenv('GITHUB_RUN_ID'), attempt=os.getenv('GITHUB_RUN_ATTEMPT'), compiler=compiler, backend=backend, platform=platform.platform(), status='incomplete', commands=[], results=[])
    def run(args, name, accept=(0,)):
        log=out/(name+'.log')
        entry=dict(argv=args,log=log.name)
        record['commands'].append(entry)
        with log.open('wb') as f:
            proc=subprocess.run(args,cwd=out,stdout=f,stderr=subprocess.STDOUT,timeout=900)
        entry['exit_code']=proc.returncode
        result=log.read_text(errors='replace')
        if proc.returncode not in accept:
            print(result[-8000:],flush=True)
            raise RuntimeError(f'{name}: exit {proc.returncode}')
        return result
    try:
        run(['git','-C',str(ROOT),'diff','--exit-code',BASE,'HEAD','--','Source','CMakeLists.txt'],'protected-source-check')
        if msvc:
            run(['systeminfo'],'cpuinfo')
        else:
            cpu=Path('/proc/cpuinfo').read_text()
            (out/'cpuinfo.log').write_text(cpu)
            sets=[set(x.split()) for x in re.findall(r'^(?:flags|Features)\s*:\s*(.*)$',cpu,re.M)]
            if required and (not sets or any(not set(required)<=s for s in sets)):
                record['status']='unsupported_runner_cpu'
                raise RuntimeError('Required CPU features unavailable')
        run([cc,'/Bv'] if msvc else [cc,'--version'],'compiler',(0,2) if msvc else (0,))
        sources=[SRC/name for name in ('chacha.c','poly1305.c','memutils.c','intutils.c')]
        record['source_sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [*sources,*sorted(SRC.glob('*.h'))]}
        fixtures=generate(out)
        files=[str(HERE/'Harness/qualification.c'),*map(str,sources)]
        if msvc:
            common=[cc,'/nologo','/std:c11','/O2','/DNDEBUG','/Gy','/Z7','/I'+str(SRC)]
        else:
            common=[cc,'-std=gnu11','-O2','-g','-DNDEBUG','-ffunction-sections','-fdata-sections','-I'+str(SRC),*flags]
            if backend in ('scalar','arm-scalar'):
                common+=['-fno-tree-vectorize'] if compiler=='gcc' else ['-fno-vectorize','-fno-slp-vectorize']
            probe=out/'backend.c'
            probe.write_text('#include "qsccommon.h"\n')
            macros=run([*common,'-dM','-E',str(probe)],'backend-macros')
            observed={m for m in ('QSC_SYSTEM_HAS_AVX','QSC_SYSTEM_HAS_AVX2','QSC_SYSTEM_HAS_AVX512','QSC_SYSTEM_ARM_INTRINSICS') if re.search(r'^#define '+m+r'\b',macros,re.M)}
            expect={'scalar':set(),'arm-scalar':set(),'avx':{'QSC_SYSTEM_HAS_AVX'},'avx2':{'QSC_SYSTEM_HAS_AVX','QSC_SYSTEM_HAS_AVX2'},'avx512':{'QSC_SYSTEM_HAS_AVX','QSC_SYSTEM_HAS_AVX2','QSC_SYSTEM_HAS_AVX512'},'arm':{'QSC_SYSTEM_ARM_INTRINSICS'}}[backend]
            if observed!=expect or (backend=='avx512' and not re.search(r'^#define __AVX512DQ__\b',macros,re.M)):
                raise RuntimeError(f'Backend macro mismatch: {observed} != {expect}')
        os.environ['ASAN_OPTIONS']='halt_on_error=1:detect_leaks=1' if not msvc else 'halt_on_error=1'
        os.environ['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
        for mode in ('release','sanitizer'):
            exe=out/(mode+('.exe' if msvc else ''))
            if msvc:
                extra=['/fsanitize=address','/Zi'] if mode=='sanitizer' else []
                args=[*common,*extra,*files,'/Fe:'+str(exe),'/link','/INCREMENTAL:NO','/OPT:REF','/MAP:'+str(out/(mode+'.map')),'Bcrypt.lib']
            else:
                extra=['-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer','-fno-pie','-no-pie'] if mode=='sanitizer' else []
                args=[*common,*extra,*files,'-Wl,--gc-sections','-pthread','-o',str(exe)]
            run(args,mode+'-build')
            log=run([str(exe),*fixtures],mode+'-run')
            ids=re.findall(r'^\[(PASS|FAIL)\] (QSA-\S+)',log,re.M)
            if len(ids)!=len(EXPECTED) or {i for s,i in ids if s=='PASS'}!=EXPECTED or 'Summary: 12 passed, 0 failed' not in log:
                raise RuntimeError('Native test register mismatch')
            record['results'].append(dict(mode=mode,groups=ids,binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest()))
            if mode=='release':
                run(['dumpbin','/DISASM',str(exe)] if msvc else ['objdump','-d','-w',str(exe)],'disassembly')
        if compiler=='gcc':
            for name in ('chacha','poly1305'):
                run([*common,'-fanalyzer','-Wall','-Wextra','-c',str(SRC/(name+'.c')),'-o',str(out/(name+'-static.o'))],name+'-static')
            exe=out/'coverage'
            run([*common,'--coverage',*files,'-Wl,--gc-sections','-pthread','-o',str(exe)],'coverage-build')
            run([str(exe),*fixtures],'coverage-run')
            for name in ('chacha','poly1305'):
                objects=list(out.glob('*'+name+'.gcno'))
                if len(objects)!=1:
                    raise RuntimeError('Missing or ambiguous coverage object: '+name)
                run(['gcov-14','-b','-c',str(objects[0])],name+'-coverage')
        record['status']='executed_review_pending'
    except Exception as e:
        record['error']=str(e)
        print('[INCOMPLETE]',e,flush=True)
    finally:
        record['artifacts']={p.relative_to(out).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob('*')) if p.is_file()}
        (out/'results.json').write_text(json.dumps(record,indent=2)+'\n')
        (out/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n' for p in sorted(out.rglob('*')) if p.is_file()))
    return 0 if record['status']=='executed_review_pending' else 1

if __name__=='__main__':
    sys.exit(main())
