#!/usr/bin/env python3
from __future__ import annotations
import argparse, importlib.util, json, os, statistics, subprocess, tempfile, time, shutil, sys

def m1(root):
    s=importlib.util.spec_from_file_location('m1',os.path.join(root,'scripts/test-m1-vexel-cr-v1.py'))
    x=importlib.util.module_from_spec(s); sys.modules['m1']=x; s.loader.exec_module(x); return x

def batch(x, c, n, chaos=False):
    t=time.monotonic(); ds=[]; ts={}
    for i in range(n):
        q=64 if chaos and i==0 else 4096
        d=x.prepare_session(c,{'run_id':f'm5-{n}-{i}','session_quota_pages':q,'tool_quota_pages':min(q,3072),'workspace_exec':True,'bin_path':'/usr/bin/cr_agent_harness','argv':['/usr/bin/cr_agent_harness']}); ds.append(d)
        for k,v in [('problem.txt',x.M4_PROBLEM),('sample.in',x.M4_SAMPLE_IN),('sample.out',x.M4_SAMPLE_OUT)]: x.put_input_file(c,d,k,v)
    for d in ds: x.start_session(c,d)
    canceled = ds[1] if chaos else None
    oom = ds[0] if chaos else None
    if canceled: x.cancel_session(c,canceled)
    for d in ds:
        if d != canceled and d != oom: ts[d]=x.HostSessionTracker(d,model_responses=[x.M4_BUGGY_SOURCE,x.M4_FIXED_SOURCE])
    end=time.monotonic()+180*x.TIMEOUT_SCALE
    while any(t.exited_json is None for t in ts.values()):
        if time.monotonic()>end: raise TimeoutError('M5 batch timeout')
        z=c.recv_matching(lambda q:q.session_domain_id in ts,timeout_s=30); tr=ts[z.session_domain_id]
        if z.msg_type==x.MSG_BROKER_IPC:x.handle_broker_ipc_for_tracker(c,tr,z)
        elif z.msg_type==x.MSG_STDOUT_CHUNK:tr.stdout.extend(z.payload)
        elif z.msg_type==x.MSG_STDERR_CHUNK:tr.stderr.extend(z.payload)
        elif z.msg_type==x.MSG_RECEIPT_SNAPSHOT:tr.receipt_196=x.parse_receipt_196(z.payload)
        elif z.msg_type==x.MSG_SESSION_EXITED:tr.exited_json=json.loads(z.payload)
    good=[]; peaks=[]; lat=[]
    for d,tr in ts.items():
        r=tr.receipt_196; peaks += [r['receipt']['peak_pages']] if r else []
        good.append(tr.ops_seen==['session.init','model.infer','model.infer','judge.submit','judge.status','contest.finish'] and r and r['receipt']['exit_code']==0)
        lat.append(time.monotonic()-t); x.destroy_session(c,d); assert x.query_session(c,d)['state']=='not_found'
    wall=time.monotonic()-t
    if canceled: x.destroy_session(c,canceled); x.query_session(c,canceled)
    if oom: x.destroy_session(c,oom); x.query_session(c,oom)
    return {'agents':n,'wall_seconds':round(wall,3),'p50_latency_seconds':round(statistics.median(lat),3),'p95_latency_seconds':round(sorted(lat)[max(0,int(.95*len(lat))-1)],3),'throughput_agents_per_second':round(n/wall,3),'peak_pages':max(peaks or [0]),'passed':sum(good),'all_pass':all(good), 'receipts':[tr.receipt_196['receipt'] if tr.receipt_196 else None for tr in ts.values()], 'canceled':bool(canceled)}

def main():
    a=argparse.ArgumentParser(); a.add_argument('--iso',default='build/vexel-os.iso'); a.add_argument('--json-out',default='build/m5-bench.json'); a=a.parse_args(); root=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); iso=a.iso if os.path.isabs(a.iso) else os.path.join(root,a.iso); x=m1(root); wd=tempfile.mkdtemp(prefix='vexel-m5-'); p=mon=None
    try:
        img=x.build_mock_agent_ext4(wd,root); uds=os.path.join(wd,'cr_mux.sock'); ov='/usr/share/OVMF/OVMF_CODE_4M.fd'; backend='KVM' if os.access('/dev/kvm',os.R_OK|os.W_OK) else 'TCG'; cmd=['qemu-system-x86_64','-M','q35','-smp','4','-m','1024M','-display','none','-monitor','none','-no-reboot','-no-shutdown','-net','none','-drive',f'if=pflash,unit=0,format=raw,file={ov},readonly=on','-cdrom',iso,'-drive',f'id=sataext4,file={img},format=raw,if=none','-device','ide-hd,drive=sataext4,bus=ide.0','-serial','stdio','-chardev',f'socket,id=cr_mux,path={uds},server=on,wait=off','-device','isa-serial,chardev=cr_mux,iobase=0x2f8,irq=3']+(['-enable-kvm'] if backend=='KVM' else []); p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT); mon=x.Com1Monitor(p); pos=mon.wait_for('vexel> ',60); c,pos=x.launch_brokerd_and_connect(mon,uds,pos); x.do_handshake(c)
        result={'schema':'vexel.m5.bench.v1','environment':{'backend':backend,'vcpus':4,'memory_mib':1024},'matrix':[]}
        for n in (1,2,4,8):
            r=batch(x,c,n); result['matrix'].append(r); print(f'{n:>2} agents PASS={r["all_pass"]} wall={r["wall_seconds"]:.3f}s p95={r["p95_latency_seconds"]:.3f}s')
        z=batch(x,c,8,True); result['chaos_isolation']={'healthy_passed':z['passed'],'all_pass':z['passed']>=6,'row':z}; c.sock.close(); time.sleep(.5); mon.send_cmd('halt')
        try: mon.wait_for('Syncing filesystems and halting CPU',60)
        except TimeoutError: pass
        time.sleep(.3); p.terminate(); p.wait(5); p=None; subprocess.run(['e2fsck','-fn',img],check=True); result['all_pass']=all(r['all_pass'] for r in result['matrix']) and result['chaos_isolation']['all_pass']
    finally:
        if mon:mon.stop()
        if p and p.poll() is None:p.kill();p.wait()
        shutil.rmtree(wd,ignore_errors=True)
    out=a.json_out if os.path.isabs(a.json_out) else os.path.join(root,a.json_out); os.makedirs(os.path.dirname(out),exist_ok=True)
    with open(out,'w',encoding='utf8') as f:json.dump(result,f,ensure_ascii=False,indent=2);f.write('\\n')
    print(json.dumps(result,ensure_ascii=False)); return 0 if result.get('all_pass') else 1
if __name__=='__main__':raise SystemExit(main())
