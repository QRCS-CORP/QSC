import json, re, hashlib, zipfile, struct, subprocess, tempfile, bisect, argparse, shutil
from pathlib import Path
args=argparse.ArgumentParser(description='QSA-04 retained-release direct-call inventory and MSVC text reconciliation')
args.add_argument('component', type=Path)
args.add_argument('archives', type=Path, help='Directory containing github-actions-artifact-ID.zip files')
args.add_argument('output', type=Path)
args.add_argument('--llvm-objdump', default='llvm-objdump')
a=args.parse_args()
ROOT=a.component.resolve()
OUT=a.output.resolve()
OUT.mkdir(parents=True,exist_ok=True)
LLVM=shutil.which(a.llvm_objdump)
if not LLVM: raise SystemExit('llvm-objdump not found')
sha=lambda b:hashlib.sha256(b).hexdigest()
base=a.archives.resolve()
original=json.loads((ROOT/'Results/artifacts.json').read_text())['archives'];supp=json.loads((ROOT/'Results/supplemental-artifacts.json').read_text())['archives'];reg={a['artifact_id']:a for a in original+supp}
profiles=json.loads((ROOT/'Results/results.json').read_text())['profile_matrix']
roots=['qsc_rcs_initialize','qsc_rcs_set_associated','qsc_rcs_store_nonce','qsc_rcs_transform','qsc_rcs_extended_transform','qsc_rcs_dispose']

def get(aid):
 p=base/f'github-actions-artifact-{aid}.zip'; assert sha(p.read_bytes())==reg[aid]['sha256'];return zipfile.ZipFile(p)
def verify_elf_bytes(binary,log):
    # Validate every decoded instruction-byte row against an executable load segment.
    assert binary[:6]==b'\x7fELF\x02\x01'
    machine=struct.unpack_from('<H',binary,18)[0]
    assert machine in (62,183)
    phoff=struct.unpack_from('<Q',binary,32)[0]
    entsize,count=struct.unpack_from('<HH',binary,54)
    segments=[]
    for i in range(count):
        typ,flags,off,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',binary,phoff+i*entsize)
        if typ==1 and flags&1: segments.append((va,va+fs,off))
    rows=total=0
    for line in log.splitlines():
        fields=line.split('\t')
        if len(fields)<2: continue
        m=re.fullmatch(r'\s*([0-9a-f]+):\s*',fields[0])
        if not m: continue
        addr=int(m[1],16)
        text=fields[1].strip()
        if machine==183 and re.fullmatch(r'[a-f0-9]{8}',text):
            raw=int(text,16).to_bytes(4,'little')
        elif machine==62 and re.fullmatch(r'(?:[a-f0-9]{2}\s*)+',text):
            raw=bytes.fromhex(text)
        else: continue
        match=next((off+addr-lo for lo,hi,off in segments if lo<=addr and addr+len(raw)<=hi),None)
        assert match is not None and binary[match:match+len(raw)]==raw,(hex(addr),text)
        rows+=1;total+=len(raw)
    assert rows>0
    return {'instruction_byte_rows_verified':rows,'instruction_bytes_verified':total}

def parse_elf(log):
 # GNU objdump output, function boundaries and explicit control transfers.
 bodies={}; current=None
 for line in log.splitlines():
  m=re.match(r'^\s*([0-9a-f]+) <([^>]+)>:$',line)
  if m:current=m[2];bodies[current]=[];continue
  if current is None:continue
  m=re.match(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2} )+[0-9a-f]{2}|[0-9a-f]{2}|[0-9a-f]{8})\s+([a-zA-Z.][\w.]*)(?:\s+(.*))?$',line)
  if m:bodies[current].append((int(m[1],16),m[3].lower(),m[4] or ''))
 return bodies

def branch(op):
 return op.startswith('j') or op.startswith('call') or op in ['b','bl','br','blr','cbz','cbnz','tbz','tbnz'] or op.startswith('b.')
def direct_target(op,args):
 if not branch(op):return None
 m=re.search(r'\b(?:0x)?([0-9a-f]+)\s+<([^>]+)>',args)
 if m:return int(m[1],16),m[2]
 return None

def symbol_base(s):return re.split(r'\+0x[0-9a-f]+$|-0x[0-9a-f]+$',s)[0]
def norm_body(body):
 start=body[0][0]
 out=[]
 for addr,op,args in body:
  if op.startswith('nop') or op in ('int3','data16','cs','endbr64'):continue
  args=re.sub(r'\s+(?:#|//).*$', '',args) if ' // ' in args or ' # ' in args else args
  target=direct_target(op,args)
  if target:args=re.sub(r'\b(?:0x)?[0-9a-f]+\s+<[^>]+>',f'local_offset_{target[0]-start}',args)
  out.append(op+' '+args)
 return '\n'.join(out)
def reach(bodies):
 pending=roots.copy();seen=set();external=set();unresolved=[];rows=[]
 while pending:
  name=pending.pop()
  if name in seen:continue
  seen.add(name)
  body=bodies.get(name)
  if not body:unresolved.append({'function':name,'reason':'missing_symbol_body'});continue
  edges=set();indirect=[];conds=0
  for addr,op,args in body:
   if not branch(op):continue
   if not(op.startswith('call') or op in ['b','bl','br','blr','jmp','jmpq']):conds+=1
   t=direct_target(op,args)
   if t:
    target=symbol_base(t[1])
    if target==name:continue
    if target.endswith('@plt') or target.endswith('@Base'):external.add(target);edges.add(target);continue
    if target in bodies:edges.add(target);pending.append(target)
    else:unresolved.append({'function':name,'target':target,'reason':'target_not_parsed'})
   else:indirect.append(op);unresolved.append({'function':name,'reason':'unresolved_control_transfer','mnemonic':op})
  rows.append({'symbol':name,'instruction_rows':len(body),'conditional_control_transfers':conds,'direct_callees':sorted(edges),'unresolved_transfer_count':len(indirect),'semantic_status':'inventory_only'})
 return {'roots':roots,'reachable_functions':sorted(rows,key=lambda x:x['symbol']),'external_boundaries':sorted(external),'unresolved':unresolved}

def pe_section(data,name):
 pe=struct.unpack_from('<I',data,0x3c)[0];n=struct.unpack_from('<H',data,pe+6)[0];opt=struct.unpack_from('<H',data,pe+20)[0];pos=pe+24+opt;base=struct.unpack_from('<Q',data,pe+24+24)[0];
 for i in range(n):
  nm,vs,va,sz,ptr=struct.unpack_from('<8sIIII',data,pos+i*40)
  if nm.rstrip(b'\0')==name:return base+va,data[ptr:ptr+min(vs,sz)]
 raise ValueError(name)
def pe_symbols(mp):
 syms=[]
 for l in mp.splitlines():
  m=re.match(r'\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9A-Fa-f]{16})\s+f\s+(?:i\s+)?(\S+)',l)
  if m:syms.append((int(m[2],16),m[1],m[3]))
 return sorted(set(syms))
def pe_bodies(z,syms):
 # Decode exact executable rather than treating a COFF object as release code.
 with tempfile.TemporaryDirectory() as td:
  p=Path(td)/'release.exe';p.write_bytes(z.read('release.exe'))
  log=subprocess.check_output([LLVM,'-d','--no-show-raw-insn',str(p)],text=True)
 byaddr={}
 for address,name,owner in syms:byaddr.setdefault(address,[]).append((name,owner))
 starts=sorted(byaddr);result={name:[] for _,name,_ in syms}
 for l in log.splitlines():
  m=re.match(r'^\s*([0-9a-fA-F]+):\s+([a-z][\w.]*)(?:\s+(.*))?$',l)
  if not m:continue
  addr=int(m[1],16);i=bisect.bisect_right(starts,addr)-1
  if i<0:continue
  op,args=m[2],m[3] or ''
  t=re.search(r'\b0x([0-9a-fA-F]+)\s+<[^>]+>',args) if branch(op) else None
  for name,owner in byaddr[starts[i]]:
   if t:
    target=int(t[1],16);ti=bisect.bisect_right(starts,target)-1
    if ti>=0:
     ts=starts[ti];tn=name if ts==starts[i] else byaddr[ts][0][0]
     new=f'{target:x} <{tn}'+(f'+0x{target-ts:x}' if target!=ts else '')+'>'
     arg=re.sub(r'\b0x[0-9a-fA-F]+\s+<[^>]+>',new,args,count=1)
    else:arg=args
   else:arg=args
   result[name].append((addr,op,arg))
 return result

records=[];variants={};pe_reconciliation=[]
for p in profiles:
 aid=p['artifact_id'];z=get(aid);j=json.loads(z.read('results.json'));binary='release.exe' if p['compiler']=='msvc' else 'release';raw=z.read(binary);assert sha(raw)==next(x['binary_sha256'] for x in j['results'] if x['mode']=='release')
 r=dict(p,release_sha256=sha(raw),archive_sha256=reg[aid]['sha256'],source_commit=j['source_commit'],assurance_commit=j['assurance_commit'],compiler_version=z.read('compiler-version.log').decode(errors='replace').strip(),release_command=next(x['argv'] for x in j['commands'] if x['log']=='release-build.log'),disassembly_sha256=sha(z.read('disassembly.log')))
 if binary=='release':
  log=z.read('disassembly.log').decode(errors='replace');r['disassembly_byte_check']=verify_elf_bytes(raw,log);bodies=parse_elf(log);r['call_graph']=reach(bodies);r['mapping']='retained ELF symbol disassembly; instruction bytes verified against release executable'
 else:
  other=16635879826 if p['round_profile']=='default' else 16636058868;mp=get(other);rawmp=mp.read('release.exe');addr,a=pe_section(raw,b'.text');addr2,b=pe_section(rawmp,b'.text');assert addr==addr2 and len(a)==len(b)
  syms=pe_symbols(mp.read('release.map').decode(errors='replace'));starts=sorted({v for v,_,_ in syms});intervals=[]
  for start,name,owner in syms:
   if owner not in ['rcs.obj','sha3.obj','intutils.obj','memutils.obj']:continue
   i=bisect.bisect_right(starts,start);end=starts[i] if i<len(starts) else addr+len(a)
   assert addr<=start<end<=addr+len(a)
   ba=a[start-addr:end-addr];bb=b[start-addr:end-addr];assert ba==bb,(aid,name)
   intervals.append({'symbol':name,'object':owner,'bytes':len(ba),'sha256':sha(ba),'same_bytes':True})
  assert len(intervals)==46
  diff=sum(x!=y for x,y in zip(a,b));pe_reconciliation.append({'original_artifact_id':aid,'mapped_artifact_id':other,'original_binary_sha256':sha(raw),'mapped_binary_sha256':sha(rawmp),'original_text_sha256':sha(a),'mapped_text_sha256':sha(b),'text_bytes':len(a),'different_text_bytes':diff,'mapped_dependency_intervals':intervals,'scope':'byte equality of mapped intervals; not whole-binary identity, runtime or data-reference equivalence'})
  bodies=pe_bodies(z,syms);r['call_graph']=reach(bodies);r['mapping']='original PE re-decoded using supplemental map; matching RCS and dependency text intervals verified';r['mapped_artifact_id']=other
 for symbol in ['qsc_intutils_verify','qsc_memutils_secure_erase']:
  body=bodies.get(symbol);assert body
  sig=norm_body(body);h=sha(sig.encode());v=variants.setdefault(symbol,{}).setdefault(h,{'profiles':[],'disassembly':sig});v['profiles'].append(aid)
  r.setdefault('leaf_variant_sha256',{})[symbol]=h
 records.append(r)
output={'schema_version':'1.0','status':'author_review_partial_semantic','source_commit':'6b9f223b84b0614557d4051892786a0fcdbaa914','llvm_objdump_version':subprocess.check_output([LLVM,'--version'],text=True).splitlines()[1].strip(),'profiles':records,'pe_reconciliation':pe_reconciliation,'scope':'Static direct-call and transfer inventory; no automated taint/noninterference proof. All original release binaries identified; PE text correspondence checked for the mapped intervals. Runtime calls and unresolved targets are separate boundaries.'}
(OUT/'transitive-inventory.json').write_text(json.dumps(output,indent=2)+'\n');(OUT/'leaf-variants.json').write_text(json.dumps(variants,indent=2)+'\n')
print('profiles',len(records),'functions',sum(len(r['call_graph']['reachable_functions']) for r in records),'unresolved',sum(len(r['call_graph']['unresolved']) for r in records))
print('external',sorted({v for r in records for v in r['call_graph']['external_boundaries']}))
print('variant counts',{k:len(v) for k,v in variants.items()});print('PE',[(v['original_artifact_id'],v['different_text_bytes'],len(v['mapped_dependency_intervals'])) for v in pe_reconciliation])
for r in records: print(r['compiler'],r['backend'],r['round_profile'],len(r['call_graph']['reachable_functions']),len(r['call_graph']['unresolved']),r['call_graph']['external_boundaries'])
