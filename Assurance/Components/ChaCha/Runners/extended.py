"""QSA-16 hosted-only extended qualification with retained primary evidence."""
import hashlib
import json
import math
import os
import platform
import re
import statistics
import subprocess
import sys
from pathlib import Path
from qualify import BACKENDS, BASE, HERE, ROOT, SRC


def main():
    if os.getenv('GITHUB_ACTIONS') != 'true':
        raise RuntimeError('GitHub-hosted execution required')
    mode, compiler, backend, dest = sys.argv[1:5]
    out = Path(dest).resolve()
    out.mkdir(parents=True, exist_ok=False)
    cc = {'gcc':'gcc-14','clang':'clang-18'}[compiler]
    flags, required = BACKENDS[backend]
    rec = dict(campaign='QSA-16', mode=mode, compiler=compiler, backend=backend,
               source_commit=BASE, assurance_commit=os.getenv('GITHUB_SHA'), run_id=os.getenv('GITHUB_RUN_ID'),
               attempt=os.getenv('GITHUB_RUN_ATTEMPT'), platform=platform.platform(), status='incomplete', commands=[], results=[])

    def run(args, name, timeout=1200):
        log = out/(name+'.log')
        ent = dict(argv=args, log=log.name)
        rec['commands'].append(ent)
        print('[START]', name, flush=True)
        with log.open('wb') as stream:
            proc = subprocess.run(args, cwd=out, stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
        ent['exit_code'] = proc.returncode
        result = log.read_text(errors='replace')
        if proc.returncode:
            print(result[-8000:], flush=True)
            raise RuntimeError(f'{name}: exit {proc.returncode}')
        print('[DONE]', name, flush=True)
        return result

    try:
        run(['git','-C',str(ROOT),'diff','--exit-code',BASE,'HEAD','--','Source','CMakeLists.txt'],'protected-source-check')
        cpu = Path('/proc/cpuinfo').read_text()
        (out/'cpuinfo.log').write_text(cpu)
        feature_sets = [set(x.split()) for x in re.findall(r'^(?:flags|Features)\s*:\s*(.*)$',cpu,re.M)]
        if required and (not feature_sets or any(not set(required)<=s for s in feature_sets)):
            rec['status'] = 'unsupported_runner_cpu'
            raise RuntimeError('Required CPU features unavailable')
        run([cc,'--version'],'compiler')
        common = [cc,'-std=gnu11','-O2','-g','-DNDEBUG','-I'+str(SRC),*flags]
        if backend in ('scalar','arm-scalar'):
            common += ['-fno-tree-vectorize'] if compiler=='gcc' else ['-fno-vectorize','-fno-slp-vectorize']
        probe = out/'backend.c'
        probe.write_text('#include "qsccommon.h"\n')
        macros = run([*common,'-dM','-E',str(probe)],'backend-macros')
        observed = {m for m in ('QSC_SYSTEM_HAS_AVX','QSC_SYSTEM_HAS_AVX2','QSC_SYSTEM_HAS_AVX512','QSC_SYSTEM_ARM_INTRINSICS') if re.search(r'^#define '+m+r'\b',macros,re.M)}
        expect = {'scalar':set(),'arm-scalar':set(),'avx':{'QSC_SYSTEM_HAS_AVX'},'avx2':{'QSC_SYSTEM_HAS_AVX','QSC_SYSTEM_HAS_AVX2'},'avx512':{'QSC_SYSTEM_HAS_AVX','QSC_SYSTEM_HAS_AVX2','QSC_SYSTEM_HAS_AVX512'},'arm':{'QSC_SYSTEM_ARM_INTRINSICS'}}[backend]
        if observed != expect or (backend=='avx512' and not re.search(r'^#define __AVX512DQ__\b',macros,re.M)):
            raise RuntimeError(f'Unexpected backend: {observed}')
        sources = [str(SRC/s) for s in ('chacha.c','poly1305.c','intutils.c','memutils.c')]
        exe = out/'target'
        rec['source_sha256'] = {Path(s).name:hashlib.sha256(Path(s).read_bytes()).hexdigest() for s in sources}
        if mode == 'timing':
            dudect = Path(sys.argv[5]).resolve()
            revision = run(['git','-C',str(dudect),'rev-parse','HEAD'],'dudect-revision').strip()
            if revision != 'dc269651fb2567e46755cfb2a13d3875592968b5':
                raise RuntimeError('Unexpected Dudect revision')
            run([*common,'-I'+str(dudect/'src'),str(HERE/'Harness/timing.c'),*sources,'-lm','-pthread','-o',str(exe)],'build')
            cpu_id = min(os.sched_getaffinity(0))
            rec['affinity_cpu'] = cpu_id
            targets = [(0,'positive-control'),(1,'negative-control'),(2,'stream-64'),(3,'poly-17'),(4,'aead-17')]
            if backend != 'scalar':
                targets += [(5,'stream-8320'),(6,'poly-8320')]
            for target,name in targets:
                trace = out/(name+'.bin')
                log = run(['taskset','-c',str(cpu_id),str(exe),str(target),str(trace)],name,timeout=1800)
                m = re.search(r'^QSA_RESULT (\d+) (\d+) (\d+) (\d+) (\d+) (\d+) (\S+) (\d+)$',log,re.M)
                if not m or int(m[1]) != target:
                    raise RuntimeError('Missing measurement result')
                t = float(m[7]); n0=int(m[3]); n1=int(m[4]); detected=int(m[8])==1
                good = math.isfinite(t) and ((detected and t>=10) if target==0 else (not detected and t<10 and n0+n1>=1000000))
                rec['results'].append(dict(id=name, target=target, class0=n0, class1=n1, max_abs_t=t, detected=detected, trace=trace.name,
                    trace_bytes=trace.stat().st_size, status=('control_qualified' if target<2 else 'no_timing_difference_detected') if good else 'review_required'))
            rec['status'] = 'screening_completed' if all(r['status']!='review_required' for r in rec['results']) else 'review_required'
        elif mode == 'fuzz':
            os.environ['ASAN_OPTIONS']='halt_on_error=1:detect_leaks=1'
            os.environ['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
            run([*common,'-fsanitize=fuzzer,address,undefined','-fno-sanitize-recover=all',str(HERE/'Harness/fuzz.c'),*sources,'-pthread','-o',str(exe)],'build')
            corpus=out/'corpus'; corpus.mkdir()
            for n in (1,15,16,17,63,64,65,1023,1024,1025,8191,8192,8193):
                (corpus/f'seed-{n}').write_bytes(hashlib.shake_256(f'QSA16/fuzz/{n}'.encode()).digest(n))
            log=run([str(exe),str(corpus),'-seed=1616','-runs=100000','-max_len=8320','-timeout=10','-print_final_stats=1','-artifact_prefix='+str(out)+'/' ],'fuzz-run',timeout=1800)
            m=re.search(r'stat::number_of_executed_units:\s*(\d+)',log)
            if not m or int(m[1])<100000:
                raise RuntimeError('Fuzz execution count not established')
            rec['results'].append(dict(id='QSA-AEAD-FUZZ-001',executions=int(m[1]),status='executed_review_pending',scope='valid record round-trip, exact allocations'))
            rec['status']='executed_review_pending'
        elif mode == 'thread':
            os.environ['TSAN_OPTIONS']='halt_on_error=1'
            run([*common,'-fsanitize=thread','-fno-omit-frame-pointer',str(HERE/'Harness/concurrency.c'),*sources,'-pthread','-o',str(exe)],'build')
            log=run([str(exe)],'thread-run')
            if '[PASS] QSA-AEAD-THREAD-001 1024' not in log:
                raise RuntimeError('Missing concurrency result')
            rec['results'].append(dict(id='QSA-AEAD-THREAD-001',records=1024,status='executed_review_pending'))
            rec['status']='executed_review_pending'
        elif mode == 'performance':
            run([*common,str(HERE/'Harness/performance.c'),*sources,'-pthread','-o',str(exe)],'build')
            cpu_id=min(os.sched_getaffinity(0)); rec['affinity_cpu']=cpu_id
            log=run(['taskset','-c',str(cpu_id),str(exe)],'performance-run')
            groups={}
            for ident,length,it,index,elapsed in re.findall(r'^QSA_PERF (\S+) (\d+) (\d+) (\d+) (\S+)$',log,re.M):
                t=float(elapsed)
                if not math.isfinite(t) or t<=0: raise RuntimeError('Invalid sample')
                groups.setdefault((ident,int(length)),[]).append((int(index),int(it),t))
            wanted={(i,n) for i in ('QSA-CHACHA-PERF-001','QSA-POLY1305-PERF-001','QSA-AEAD-PERF-001') for n in (64,8320)}
            if set(groups)!=wanted: raise RuntimeError('Missing performance profile')
            for (ident,n), samples in groups.items():
                if sorted(s[0] for s in samples)!=list(range(9)) or any(s[1]!=2048 for s in samples): raise RuntimeError('Incomplete sample set')
                rates=[n*it/t/(1024**2) for _,it,t in samples]
                rec['results'].append(dict(id=ident,bytes=n,iterations=2048,samples=9,median_MiB_s=statistics.median(rates),min_MiB_s=min(rates),max_MiB_s=max(rates)))
            rec['status']='executed_review_pending'
        else:
            raise RuntimeError('Unknown mode')
        rec['binary_sha256']=hashlib.sha256(exe.read_bytes()).hexdigest()
    except Exception as exc:
        rec['error']=str(exc)
        print('[INCOMPLETE]',exc,flush=True)
    finally:
        rec['artifacts']={p.relative_to(out).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob('*')) if p.is_file()}
        (out/'results.json').write_text(json.dumps(rec,indent=2)+'\n')
        (out/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}\n' for p in sorted(out.rglob('*')) if p.is_file() and p.name!='SHA256SUMS'))
    return 0 if rec['status'] in ('executed_review_pending','screening_completed') else 1

if __name__=='__main__':
    sys.exit(main())
