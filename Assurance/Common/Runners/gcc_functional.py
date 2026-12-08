"""Reusable GCC scalar functional and sanitizer campaign; run on GitHub Actions."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import traceback
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, cwd, log, env=None):
    with log.open('wb') as f:
        p = subprocess.run(args, cwd=cwd, stdout=f, stderr=subprocess.STDOUT,
                           env=env, timeout=600, check=False)
    return p.returncode


def main():
    profile = json.loads(Path(sys.argv[1]).read_text())
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = ROOT / 'Source/QSC'
    cc = profile['compiler']
    expected = set(profile['tests'])
    record = {'schema_version':'0.1','component':profile['component'],
              'source_commit':profile['source_commit'],
              'assurance_commit':os.getenv('GITHUB_SHA'),
              'workflow_run_id':os.getenv('GITHUB_RUN_ID'),
              'workflow_run_attempt':os.getenv('GITHUB_RUN_ATTEMPT'),
              'timestamp':datetime.now(timezone.utc).isoformat(),
              'environment':platform.platform(), 'compiler':None,
              'architecture':platform.machine(),'backend':'scalar',
              'status':'blocked','runs':[], 'product_claims':[],
              'pending':profile['pending']}
    try:
        assert platform.machine() == 'x86_64' and platform.system() == 'Linux'
        subprocess.run(['git','diff','--exit-code',profile['source_commit'],'HEAD','--','Source','CMakeLists.txt'],cwd=ROOT,check=True)
        record['compiler'] = subprocess.check_output([cc,'--version'],text=True)
        record['source_sha256'] = {s:sha(source/s) for s in profile['sources']}
        record['harness_sha256'] = sha(ROOT/profile['harness'])
        record['reference_sha256'] = sha(ROOT/profile['reference'])
        if run([sys.executable,str(ROOT/profile['reference'])],out,out/'reference.log') != 0:
            raise RuntimeError('Independent oracle failed')
        flags = ['-std=gnu11','-O2','-g','-march=x86-64','-mtune=generic','-mno-avx','-mno-avx2','-mno-avx512f','-mno-aes','-fno-tree-vectorize','-I'+str(source)]
        all_ok = True
        for mode,extra in [('release',[]),('asan-ubsan',['-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer','-fno-pie','-no-pie'])]:
            binary = out/mode
            args = [cc,*flags,*extra,str(ROOT/profile['harness']),*[str(source/s) for s in profile['sources']],'-pthread','-o',str(binary)]
            item = {'mode':mode,'build_command':args,'status':'blocked','cases':[]}
            record['runs'].append(item)
            item['build_exit'] = run(args,out,out/(mode+'-build.log'))
            if item['build_exit'] != 0:
                all_ok = False
                continue
            item['binary_sha256'] = sha(binary)
            env = os.environ.copy()
            env.update(ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
            log = out/(mode+'-run.log')
            item['execute_exit'] = run([str(binary)],out,log,env)
            content = log.read_text(errors='replace')
            matches = re.findall(r'^\[(PASS|FAIL)\] (\S+) (.+)$',content,re.M)
            item['cases'] = [{'id':i,'name':n,'result':s.lower()} for s,i,n in matches]
            ok = (item['execute_exit']==0 and len(matches)==len(expected)
                  and {i for _,i,_ in matches}==expected
                  and all(s=='PASS' for s,_,_ in matches)
                  and 'Summary: PASS' in content
                  and not re.search(r'ERROR: (?:AddressSanitizer|LeakSanitizer)|runtime error:',content))
            item['status'] = 'pass' if ok else 'fail'
            all_ok = all_ok and ok
        record['status'] = 'pass' if all_ok else 'fail'
    except Exception as exc:
        record['error'] = str(exc)
        (out/'runner-error.log').write_text(traceback.format_exc())
    finally:
        record['artifacts'] = {p.name:sha(p) for p in sorted(out.iterdir()) if p.is_file()}
        (out/'results.json').write_text(json.dumps(record,indent=2)+'\n')
        lines = ['# QSA-01A execution summary','','Status: '+record['status'],'','Source: '+record['source_commit'],'','Scope: GCC scalar functional and sanitizer campaign only.','']
        for item in record['runs']:
            lines += ['## '+item['mode'],'','Status: '+item['status'],'']
            lines += [f"- {c['id']}: {c['result']} — {c['name']}" for c in item['cases']]
        lines += ['','Pending: '+', '.join(record['pending']),'','This is not a formal proof or certification.']
        (out/'README.md').write_text('\n'.join(lines)+'\n')
        (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(out.iterdir()) if p.is_file() and p.name!='SHA256SUMS'))
    return 0 if record['status']=='pass' else 1


if __name__ == '__main__':
    sys.exit(main())
