#!/usr/bin/python3
"""Fixed SYSGuard v2.4.2 -> v2.4.3 maintenance. Not a general installer."""
import argparse, fcntl, hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
NEW = {'usr/local/lib/sysguard/sysguard-detail-store.py': ('0644',
                                                     '0e53abd314759658e8611a71b9959ad73718e08804b16485a52583fecafad886'),
 'usr/local/lib/sysguard/sysguard-detail-summary.py': ('0644',
                                                       'cd837aea6d7787127dd291b51b15ec4ec860037b2f637a5ba1bd740852ce2ff8'),
 'usr/local/lib/sysguard/sysguard-platform.py': ('0644',
                                                 '1b8065a97c3996818cf6e8255bb31193607cb66ae8f55ca75b3b6b91ced41b41'),
 'usr/local/lib/sysguard/sysguard-report-operator.py': ('0644',
                                                        'b05c5f30fd91f69e401d027db8d7914f40b267ac48ac1533c6a5f1851f754dca'),
 'usr/local/lib/sysguard/sysguard-report-publish-cli.py': ('0644',
                                                           '87ca16c53d210620425da4f9fc339d8bb308abc3276fd878f9daf53bc0b94472'),
 'usr/local/lib/sysguard/sysguard-report-publisher.py': ('0644',
                                                         '82d19eb15850814c343d52886e886ea3e971a4b8d28004ea0df559c32ed511c2'),
 'usr/local/share/bash-completion/completions/sysguard-v2': ('0644',
                                                             'e03301b58d563605f97cb78388e685a8f0243f61cbefdcd0dd685154c2498f42'),
 'usr/local/share/man/man1/sysguard-v2.1': ('0644', '7515031c5332e9105a30d6a234e81da3411a3ea434150e3cff1e393d94f2435e'),
 'usr/local/share/man/man5/sysguard.conf.5': ('0644',
                                              '07139d12bdfccbf004d7ec7756adc1b050a8eddffbf04e3b89f7b38534213d3a'),
 'usr/local/share/man/man7/sysguard-aide.7': ('0644',
                                              '0d8b90064c90ec8131ed7612c84d62c3c03d2405f4149ff0e57a15f986e095d0'),
 'usr/local/share/man/man7/sysguard-report.7': ('0644',
                                                'ea0d02478b53a8483ed72faf3240aa74426c28a114301f847cd8ea056412f07b'),
 'usr/local/bin/sysguard-v2': ('0755', '7cba4306a0be3ad3fc4a5e573bafbf4f9a20a7d121894b0a745d2b3089a0a979')}
OLD = {'usr/local/lib/sysguard/sysguard-platform.py': ('0644',
                                                 'cfca96423cc90fcf226bbe5b88448426182e9faff57f1a84e05966c8d619691a'),
 'usr/local/lib/sysguard/sysguard-report-publish-cli.py': ('0644',
                                                           '8c6a018f333983627cff2fc09c3a092720944e7fb181f3601c03ffb883eaaa2a'),
 'usr/local/lib/sysguard/sysguard-report-publisher.py': ('0644',
                                                         'f456b7bfa43529a08b54716f34f557bf5f6dc95116f865b5c916cf5688736dc2'),
 'usr/local/share/bash-completion/completions/sysguard-v2': ('0644',
                                                             '0af54318421f4d8c0aada5723125de78bd17e0dcd801914a592e42ebb4d0327d'),
 'usr/local/share/man/man1/sysguard-v2.1': ('0644', '5108b1041ff319d2daad3085b0102249aaed14b0cde646d09fe3befc1e327201'),
 'usr/local/share/man/man5/sysguard.conf.5': ('0644',
                                              '2b04689505273cba873fc04ec0ec5ec60ef3b11f654100e37d4b6c3049f4cc47'),
 'usr/local/share/man/man7/sysguard-aide.7': ('0644',
                                              '4624e05a94b7bbc3a9f724718d59b0ee2e232087b181b6c09127ab0a704230dc'),
 'usr/local/share/man/man7/sysguard-report.7': ('0644',
                                                'f94e4b3fec363ea3d39835b32b067123611c836e151af32f6cf4d74ca57d0fac'),
 'usr/local/bin/sysguard-v2': ('0755', 'de2ba0c28fbfb49471c812667da323b9c705ce5a2da9daaf709fc57854ddf0bc')}
BASE_RUNTIME = {'usr/local/bin/sysguard-v2': 'de2ba0c28fbfb49471c812667da323b9c705ce5a2da9daaf709fc57854ddf0bc',
 'usr/local/lib/sysguard/debsecan-classifier.py': '313c59a7d6e8bacc4c59986cf5314a81806b1a0bb4065c2d527cb35dcaaeedec',
 'usr/local/lib/sysguard/sysguard-aide-contract.py': '42d05588a414b6f0d8513151791dc0e2a455f426c837f6b67149f479cc4c115a',
 'usr/local/lib/sysguard/sysguard-aide-cycle.py': 'd36bc1d9a0b527f9492d42ccaf570a9d73640c4a3cb0ff02e7d36868e929cf21',
 'usr/local/lib/sysguard/sysguard-aide-dispatch.py': '9b2802bca526c214931741bb6131f4df2170ebd1e29f18cd069b80dba3a6e079',
 'usr/local/lib/sysguard/sysguard-aide-inventory.py': '1809e1a6570551193a177da2c2429dcabfa0468febe40084df5f332e7ee06d89',
 'usr/local/lib/sysguard/sysguard-aide-store.py': '9a41a321ba077673b002616a5525f60fd4818aa6e6014ed8738ed1c7e73c5e21',
 'usr/local/lib/sysguard/sysguard-audit-plan.py': '54cab96548560da6aae4cf09f9e1390b20a21cb9591d84b763444b250fe4e55e',
 'usr/local/lib/sysguard/sysguard-config-preflight.py': '05c5941bab80d5f6962b4d36196ce2d647834b5ed7d115b103207b52fbc980f0',
 'usr/local/lib/sysguard/sysguard-config.py': '6671f884b83ea7adae42fbb84690bbc6fb21877e26fdd67751154ac21087a7cc',
 'usr/local/lib/sysguard/sysguard-console.py': '47449bc7ddd21030ff40c0a359586d79002cb31026fa57571d1c9e541554af56',
 'usr/local/lib/sysguard/sysguard-correlate.py': '731f11035c09077bef333546929850202332ac5ecfe9b01eda626b7e4f44a96a',
 'usr/local/lib/sysguard/sysguard-lynis-config.py': 'e8ca45c8368cdb865a5ce8ca294a5d59c489c274ac9da7f08a1aff8bf2135ed3',
 'usr/local/lib/sysguard/sysguard-lynis-log-normalize.py': '20c4669155c52a9957beb16c6e304f58772ab97388937af6172bdf4f84509230',
 'usr/local/lib/sysguard/sysguard-oval-coverage.py': 'ece634731822c63aac04b49b0caff982308403ee88ea656b71976d05602101df',
 'usr/local/lib/sysguard/sysguard-oval.py': '9c4040f54b1a94a316e02e1f0aa4078537760c19ef1f0b8b04aa3f53ef06b64e',
 'usr/local/lib/sysguard/sysguard-platform.py': 'cfca96423cc90fcf226bbe5b88448426182e9faff57f1a84e05966c8d619691a',
 'usr/local/lib/sysguard/sysguard-report-combined.py': 'e1104c9a3b7d2ddd79be16eaa53de5639b3ff4d98c307705160641338810ecb9',
 'usr/local/lib/sysguard/sysguard-report-model.py': '7b9f61d48d52c3bcd9b6cc9fe118c864de260a9f2f52f9ccd544c7e88f91c9ab',
 'usr/local/lib/sysguard/sysguard-report-offline.py': 'c336098618b608bd3bcecf60a8465ac196a32597f7ac8d6336897100e28cee2e',
 'usr/local/lib/sysguard/sysguard-report-online.py': 'bf9bfff04f75cccf0bf4be13be9602d1d104f77b21ec2e941f2b7d96a29034c1',
 'usr/local/lib/sysguard/sysguard-report-publish-cli.py': '8c6a018f333983627cff2fc09c3a092720944e7fb181f3601c03ffb883eaaa2a',
 'usr/local/lib/sysguard/sysguard-report-publisher.py': 'f456b7bfa43529a08b54716f34f557bf5f6dc95116f865b5c916cf5688736dc2',
 'usr/local/lib/sysguard/sysguard-report-render.py': '42da8ff8f3e05b9eae8620372e8ff42aa244fabdd91c0665bb7215aa78ae8e75',
 'usr/local/lib/sysguard/sysguard-rkhunter-config.py': '1049e612a3260b1bdd7eb56e6ee696ceae7120311c58fa02840dc25a8e3658c6',
 'usr/local/share/bash-completion/completions/sysguard-v2': '0af54318421f4d8c0aada5723125de78bd17e0dcd801914a592e42ebb4d0327d',
 'usr/local/share/man/man1/sysguard-v2.1': '5108b1041ff319d2daad3085b0102249aaed14b0cde646d09fe3befc1e327201',
 'usr/local/share/man/man5/sysguard.conf.5': '2b04689505273cba873fc04ec0ec5ec60ef3b11f654100e37d4b6c3049f4cc47',
 'usr/local/share/man/man7/sysguard-aide.7': '4624e05a94b7bbc3a9f724718d59b0ee2e232087b181b6c09127ab0a704230dc',
 'usr/local/share/man/man7/sysguard-report.7': 'f94e4b3fec363ea3d39835b32b067123611c836e151af32f6cf4d74ca57d0fac'}
TARGET_RUNTIME = {'usr/local/bin/sysguard-v2': '7cba4306a0be3ad3fc4a5e573bafbf4f9a20a7d121894b0a745d2b3089a0a979',
 'usr/local/lib/sysguard/debsecan-classifier.py': '313c59a7d6e8bacc4c59986cf5314a81806b1a0bb4065c2d527cb35dcaaeedec',
 'usr/local/lib/sysguard/sysguard-aide-contract.py': '42d05588a414b6f0d8513151791dc0e2a455f426c837f6b67149f479cc4c115a',
 'usr/local/lib/sysguard/sysguard-aide-cycle.py': 'd36bc1d9a0b527f9492d42ccaf570a9d73640c4a3cb0ff02e7d36868e929cf21',
 'usr/local/lib/sysguard/sysguard-aide-dispatch.py': '9b2802bca526c214931741bb6131f4df2170ebd1e29f18cd069b80dba3a6e079',
 'usr/local/lib/sysguard/sysguard-aide-inventory.py': '1809e1a6570551193a177da2c2429dcabfa0468febe40084df5f332e7ee06d89',
 'usr/local/lib/sysguard/sysguard-aide-store.py': '9a41a321ba077673b002616a5525f60fd4818aa6e6014ed8738ed1c7e73c5e21',
 'usr/local/lib/sysguard/sysguard-audit-plan.py': '54cab96548560da6aae4cf09f9e1390b20a21cb9591d84b763444b250fe4e55e',
 'usr/local/lib/sysguard/sysguard-config-preflight.py': '05c5941bab80d5f6962b4d36196ce2d647834b5ed7d115b103207b52fbc980f0',
 'usr/local/lib/sysguard/sysguard-config.py': '6671f884b83ea7adae42fbb84690bbc6fb21877e26fdd67751154ac21087a7cc',
 'usr/local/lib/sysguard/sysguard-console.py': '47449bc7ddd21030ff40c0a359586d79002cb31026fa57571d1c9e541554af56',
 'usr/local/lib/sysguard/sysguard-correlate.py': '731f11035c09077bef333546929850202332ac5ecfe9b01eda626b7e4f44a96a',
 'usr/local/lib/sysguard/sysguard-detail-store.py': '0e53abd314759658e8611a71b9959ad73718e08804b16485a52583fecafad886',
 'usr/local/lib/sysguard/sysguard-detail-summary.py': 'cd837aea6d7787127dd291b51b15ec4ec860037b2f637a5ba1bd740852ce2ff8',
 'usr/local/lib/sysguard/sysguard-lynis-config.py': 'e8ca45c8368cdb865a5ce8ca294a5d59c489c274ac9da7f08a1aff8bf2135ed3',
 'usr/local/lib/sysguard/sysguard-lynis-log-normalize.py': '20c4669155c52a9957beb16c6e304f58772ab97388937af6172bdf4f84509230',
 'usr/local/lib/sysguard/sysguard-oval-coverage.py': 'ece634731822c63aac04b49b0caff982308403ee88ea656b71976d05602101df',
 'usr/local/lib/sysguard/sysguard-oval.py': '9c4040f54b1a94a316e02e1f0aa4078537760c19ef1f0b8b04aa3f53ef06b64e',
 'usr/local/lib/sysguard/sysguard-platform.py': '1b8065a97c3996818cf6e8255bb31193607cb66ae8f55ca75b3b6b91ced41b41',
 'usr/local/lib/sysguard/sysguard-report-combined.py': 'e1104c9a3b7d2ddd79be16eaa53de5639b3ff4d98c307705160641338810ecb9',
 'usr/local/lib/sysguard/sysguard-report-model.py': '7b9f61d48d52c3bcd9b6cc9fe118c864de260a9f2f52f9ccd544c7e88f91c9ab',
 'usr/local/lib/sysguard/sysguard-report-offline.py': 'c336098618b608bd3bcecf60a8465ac196a32597f7ac8d6336897100e28cee2e',
 'usr/local/lib/sysguard/sysguard-report-online.py': 'bf9bfff04f75cccf0bf4be13be9602d1d104f77b21ec2e941f2b7d96a29034c1',
 'usr/local/lib/sysguard/sysguard-report-operator.py': 'b05c5f30fd91f69e401d027db8d7914f40b267ac48ac1533c6a5f1851f754dca',
 'usr/local/lib/sysguard/sysguard-report-publish-cli.py': '87ca16c53d210620425da4f9fc339d8bb308abc3276fd878f9daf53bc0b94472',
 'usr/local/lib/sysguard/sysguard-report-publisher.py': '82d19eb15850814c343d52886e886ea3e971a4b8d28004ea0df559c32ed511c2',
 'usr/local/lib/sysguard/sysguard-report-render.py': '42da8ff8f3e05b9eae8620372e8ff42aa244fabdd91c0665bb7215aa78ae8e75',
 'usr/local/lib/sysguard/sysguard-rkhunter-config.py': '1049e612a3260b1bdd7eb56e6ee696ceae7120311c58fa02840dc25a8e3658c6',
 'usr/local/share/bash-completion/completions/sysguard-v2': 'e03301b58d563605f97cb78388e685a8f0243f61cbefdcd0dd685154c2498f42',
 'usr/local/share/man/man1/sysguard-v2.1': '7515031c5332e9105a30d6a234e81da3411a3ea434150e3cff1e393d94f2435e',
 'usr/local/share/man/man5/sysguard.conf.5': '07139d12bdfccbf004d7ec7756adc1b050a8eddffbf04e3b89f7b38534213d3a',
 'usr/local/share/man/man7/sysguard-aide.7': '0d8b90064c90ec8131ed7612c84d62c3c03d2405f4149ff0e57a15f986e095d0',
 'usr/local/share/man/man7/sysguard-report.7': 'ea0d02478b53a8483ed72faf3240aa74426c28a114301f847cd8ea056412f07b'}
MODES = {'usr/local/bin/sysguard-v2': '0755',
 'usr/local/lib/sysguard/debsecan-classifier.py': '0755',
 'usr/local/lib/sysguard/sysguard-aide-contract.py': '0644',
 'usr/local/lib/sysguard/sysguard-aide-cycle.py': '0644',
 'usr/local/lib/sysguard/sysguard-aide-dispatch.py': '0644',
 'usr/local/lib/sysguard/sysguard-aide-inventory.py': '0644',
 'usr/local/lib/sysguard/sysguard-aide-store.py': '0644',
 'usr/local/lib/sysguard/sysguard-audit-plan.py': '0644',
 'usr/local/lib/sysguard/sysguard-config-preflight.py': '0644',
 'usr/local/lib/sysguard/sysguard-config.py': '0644',
 'usr/local/lib/sysguard/sysguard-console.py': '0644',
 'usr/local/lib/sysguard/sysguard-correlate.py': '0644',
 'usr/local/lib/sysguard/sysguard-detail-store.py': '0644',
 'usr/local/lib/sysguard/sysguard-detail-summary.py': '0644',
 'usr/local/lib/sysguard/sysguard-lynis-config.py': '0644',
 'usr/local/lib/sysguard/sysguard-lynis-log-normalize.py': '0644',
 'usr/local/lib/sysguard/sysguard-oval-coverage.py': '0644',
 'usr/local/lib/sysguard/sysguard-oval.py': '0644',
 'usr/local/lib/sysguard/sysguard-platform.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-combined.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-model.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-offline.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-online.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-operator.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-publish-cli.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-publisher.py': '0644',
 'usr/local/lib/sysguard/sysguard-report-render.py': '0644',
 'usr/local/lib/sysguard/sysguard-rkhunter-config.py': '0644',
 'usr/local/share/bash-completion/completions/sysguard-v2': '0644',
 'usr/local/share/man/man1/sysguard-v2.1': '0644',
 'usr/local/share/man/man5/sysguard.conf.5': '0644',
 'usr/local/share/man/man7/sysguard-aide.7': '0644',
 'usr/local/share/man/man7/sysguard-report.7': '0644'}
class Refused(RuntimeError): pass
def require(ok,msg):
    if not ok: raise Refused(msg)
def digest(path):
    with path.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest() if hasattr(hashlib,"file_digest") else hashlib.sha256(f.read()).hexdigest()
def trusted_dir(path,uid,gid):
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==uid and st.st_gid==gid and not st.st_mode&0o022,f"Directory non fidata: {path}")
def trusted_chain(path,root,uid,gid):
    require(path.is_relative_to(root),"Percorso fuori perimetro")
    trusted_dir(root,uid,gid)
    current=root
    for part in path.relative_to(root).parts:
        current=current/part; trusted_dir(current,uid,gid)
def meta(path,uid,gid,absent=False):
    if not os.path.lexists(path):
        require(absent,f"File mancante: {path}"); return None
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==uid and st.st_gid==gid,f"File non fidato: {path}")
    return dict(sha256=digest(path),mode=format(stat.S_IMODE(st.st_mode),"04o"),uid=st.st_uid,gid=st.st_gid,mtime_ns=st.st_mtime_ns,xattrs={k:os.getxattr(path,k,follow_symlinks=False).hex() for k in sorted(os.listxattr(path,follow_symlinks=False))})
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def persist(path,value):
    fd,name=tempfile.mkstemp(prefix=".v243-journal-",dir=path.parent)
    tmp=Path(name)
    try:
        with os.fdopen(fd,"w") as f: json.dump(value,f,indent=2); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path); syncdir(path.parent)
    finally:
        if tmp.exists(): tmp.unlink()
def read_json(path,uid,gid):
    meta(path,uid,gid)
    return json.loads(path.read_text())
def new_ok(m,rel,uid,gid):
    mode,sha=NEW[rel]
    return isinstance(m,dict) and set(m)=={"sha256","mode","uid","gid","mtime_ns","xattrs"} and m["sha256"]==sha and m["mode"]==mode and m["uid"]==uid and m["gid"]==gid and type(m["mtime_ns"]) is int and isinstance(m["xattrs"],dict)
class Transaction:
    def __init__(self,root,stage,uid,gid):
        self.root=root; self.stage=stage; self.uid=uid; self.gid=gid
        self.backup=stage/"deploy-backup"; self.journal=stage/"deploy-journal.json"
        trusted_chain(self.backup,stage,uid,gid)
        self.old=read_json(self.backup/"inventory.json",uid,gid)
        require(set(self.old)==set(NEW),"Inventario backup non valido")
        for rel in NEW:
            trusted_chain((root/rel).parent,root,uid,gid)
            src=stage/"new"/rel
            trusted_chain(src.parent,stage,uid,gid)
            m=meta(src,uid,gid)
            require(m["sha256"]==NEW[rel][1],f"Payload v2.4.3 alterato: {rel}")
            if rel in OLD:
                b=self.backup/"files"/rel
                trusted_chain(b.parent,stage,uid,gid)
                m=meta(b,uid,gid)
                require(m==self.old[rel] and m["sha256"]==OLD[rel][1],f"Backup alterato: {rel}")
            else: require(self.old[rel] is None,f"Inventario nuovo percorso alterato: {rel}")
    def current(self,rel):
        p=self.root/rel
        trusted_chain(p.parent,self.root,self.uid,self.gid)
        return meta(p,self.uid,self.gid,True)
    def require_old(self):
        for rel in NEW: require(self.current(rel)==self.old[rel],f"Stato pre-upgrade/rollback inatteso: {rel}")
    def temp(self,src,target,mode=None):
        fd,name=tempfile.mkstemp(prefix=".sysguard-v243-",dir=target.parent); os.close(fd)
        tmp=Path(name)
        try:
            if mode is None: shutil.copy2(src,tmp,follow_symlinks=False)
            else:
                shutil.copyfile(src,tmp,follow_symlinks=False)
                os.chmod(tmp,int(mode,8))
            with tmp.open("rb") as f: os.fsync(f.fileno())
            return tmp
        except BaseException:
            tmp.unlink(missing_ok=True); raise
    def upgrade(self,fault=None):
        require(not os.path.lexists(self.journal),"Journal esistente; nessun nuovo aggiornamento")
        self.require_old()
        j=dict(state="upgrading",committed=[],pending=None,restored=[])
        persist(self.journal,j)
        for rel in NEW:
            require(self.current(rel)==self.old[rel],f"File modificato durante aggiornamento: {rel}")
            target=self.root/rel
            tmp=self.temp(self.stage/"new"/rel,target,NEW[rel][0])
            try:
                m=meta(tmp,self.uid,self.gid)
                require(new_ok(m,rel,self.uid,self.gid),f"Temporaneo non valido: {rel}")
                j["pending"]=dict(path=rel,meta=m,tmp=tmp.name)
                persist(self.journal,j)
                if fault: fault("before",rel)
                os.replace(tmp,target); syncdir(target.parent)
                if fault: fault("after",rel)
                require(self.current(rel)==m,f"Installazione non verificata: {rel}")
                j["committed"].append(dict(path=rel,meta=m)); j["pending"]=None
                persist(self.journal,j)
                print("[INSTALLATO]",rel,flush=True)
            finally:
                if tmp.exists(): tmp.unlink(); syncdir(target.parent)
        j["state"]="installed"; persist(self.journal,j)
        self.verify_installed()
    def load(self):
        j=read_json(self.journal,self.uid,self.gid)
        require(isinstance(j,dict) and set(j)=={"state","committed","pending","restored"},"Journal non valido")
        require(j["state"] in ("upgrading","installed") and j["restored"]==[],"Journal non avviabile: rollback parziale o gia concluso")
        committed=j["committed"]; require(isinstance(committed,list),"Journal non valido")
        paths=list(NEW)
        require(len(committed)<=len(paths),"Journal fuori perimetro")
        for i,item in enumerate(committed):
            require(isinstance(item,dict) and set(item)=={"path","meta"} and item["path"]==paths[i] and new_ok(item["meta"],paths[i],self.uid,self.gid),"Journal commit non valido")
        p=j["pending"]
        if p is not None:
            require(len(committed)<len(paths) and isinstance(p,dict) and set(p)=={"path","meta","tmp"} and p["path"]==paths[len(committed)] and new_ok(p["meta"],p["path"],self.uid,self.gid) and isinstance(p["tmp"],str) and re.fullmatch(r"\.sysguard-v243-[A-Za-z0-9_]+",p["tmp"]),"Journal pending non valido")
        if j["state"]=="installed": require(len(committed)==len(paths) and p is None,"Journal installato incompleto")
        return j
    def verify_installed(self):
        j=self.load()
        require(j["state"]=="installed","Aggiornamento non completato")
        for entry in j["committed"]: require(self.current(entry["path"])==entry["meta"],f"File installato alterato: {entry['path']}")
    def rollback(self):
        j=self.load(); affected={x["path"]:x["meta"] for x in j["committed"]}
        pending=j["pending"]; leftover=None
        if pending:
            rel=pending["path"]; current=self.current(rel)
            if current!=self.old[rel]:
                require(current==pending["meta"],f"Pending ambiguo: {rel}")
                affected[rel]=pending["meta"]
            tmp=(self.root/rel).parent/pending["tmp"]
            if os.path.lexists(tmp):
                require(meta(tmp,self.uid,self.gid)==pending["meta"],"Temporaneo pending alterato")
                leftover=tmp
        for rel in NEW:
            expected=affected.get(rel,self.old[rel])
            require(self.current(rel)==expected,f"Rollback rifiutato, stato inatteso: {rel}")
        j["state"]="rolling-back"; persist(self.journal,j)
        if leftover: leftover.unlink(); syncdir(leftover.parent)
        for rel in reversed(list(affected)):
            require(self.current(rel)==affected[rel],f"Stato modificato durante rollback: {rel}")
            target=self.root/rel
            if self.old[rel] is None: target.unlink(); syncdir(target.parent)
            else:
                tmp=self.temp(self.backup/"files"/rel,target)
                try:
                    require(meta(tmp,self.uid,self.gid)==self.old[rel],f"Ripristino temporaneo non valido: {rel}")
                    os.replace(tmp,target); syncdir(target.parent)
                finally:
                    if tmp.exists(): tmp.unlink()
            require(self.current(rel)==self.old[rel],f"Ripristino non verificato: {rel}")
            j["restored"].append(rel); persist(self.journal,j)
            print("[RIPRISTINATO]" if self.old[rel] is not None else "[RIMOSSO]",rel,flush=True)
        self.require_old(); j["state"]="rolled-back"; persist(self.journal,j)
def protected_snapshot(root):
    result={}
    roots=[root/p for p in ("usr/local/etc/sysguard", "var/lib/sysguard/aide",
                            "var/lib/sysguard/aide-profiles", "var/log/sysguard/reports",
                            "var/log/sysguard/details", "var/log/sysguard-v2.log",
                            "usr/local/lib/sysguard/lynis-validator.awk",
                            "etc/rkhunter.conf", "etc/rkhunter.conf.local",
                            "etc/lynis", "var/log/lynis-report.dat", "var/log/lynis.log")]
    def record(p):
        key=str(p)
        if not os.path.lexists(p): result[key]=None; return
        s=p.lstat()
        base=(s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_mtime_ns,s.st_ino)
        if stat.S_ISLNK(s.st_mode): result[key]=("link",base,os.readlink(p))
        elif stat.S_ISREG(s.st_mode): result[key]=("file",base,digest(p))
        elif stat.S_ISDIR(s.st_mode):
            result[key]=("dir",base)
            for child in sorted(p.iterdir()): record(child)
        else: result[key]=("other",base)
    for p in roots: record(p)
    return result
def runtime_check(root, expected, uid, gid, changed=True):
    """Check all declared payload paths, including manuals; unchanged paths first."""
    for rel, sha in expected.items():
        if not changed and rel in NEW:
            continue
        target=root/rel
        trusted_chain(target.parent,root,uid,gid)
        m=meta(target,uid,gid)
        require(m["sha256"]==sha and m["mode"]==MODES[rel],f"Payload installato inatteso: {rel}")
    if changed and expected==BASE_RUNTIME:
        for rel in set(NEW)-set(OLD):
            target=root/rel
            trusted_chain(target.parent,root,uid,gid)
            require(not os.path.lexists(target),f"Nuovo percorso gia presente: {rel}")

def prepare(root,stage,uid,gid):
    runtime_check(root,BASE_RUNTIME,uid,gid)
    backup=stage/"deploy-backup"
    require(not os.path.lexists(backup) and not os.path.lexists(stage/"deploy-journal.json"),"Backup o journal gia presente")
    saved={}
    for rel in NEW:
        target=root/rel
        trusted_chain(target.parent,root,uid,gid)
        src=stage/"new"/rel
        trusted_chain(src.parent,stage,uid,gid)
        require(meta(src,uid,gid)["sha256"]==NEW[rel][1],f"Payload alterato: {rel}")
        m=meta(target,uid,gid,True)
        require((m is not None and m["sha256"]==OLD[rel][1] and m["mode"]==OLD[rel][0]) if rel in OLD else m is None,f"Stato preesistente inatteso: {rel}")
        saved[rel]=m
    required=["usr/local/lib/sysguard/lynis-validator.awk","usr/local/etc/sysguard/aide-sysguard-v2.conf","usr/local/etc/sysguard/debsecan.whitelist","var/lib/sysguard/aide/aide-custom-v2.db"]
    optional=["usr/local/etc/sysguard/sysguard.conf","etc/rkhunter.conf","etc/rkhunter.conf.local","etc/lynis/default.prf","etc/lynis/custom.prf"]
    protected={}
    for rel in required+optional:
        path=root/rel
        if rel in optional and not os.path.lexists(path): continue
        trusted_chain(path.parent,root,uid,gid)
        protected[str(path)]=meta(path,uid,gid)["sha256"]
    require(protected[str(root/required[0])]=="6ca5e147bc0ac45ed751d25781d7d8bb3cc8e88ba21bfdc14765b5acf143c99d","Validatore Lynis inatteso")
    backup.mkdir(mode=0o700)
    for rel,m in saved.items():
        if m is None: continue
        dst=backup/"files"/rel
        dst.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(root/rel,dst,follow_symlinks=False)
        require(meta(dst,uid,gid)==m,f"Backup non identico: {rel}")
        with dst.open("rb") as f: os.fsync(f.fileno())
        syncdir(dst.parent)
    persist(backup/"inventory.json",saved)
    (backup/"operational.sha256").write_text("".join(f"{h}  {path}\n" for path,h in protected.items()))
    files=sorted(p for p in backup.rglob("*") if p.is_file())
    (backup/"MANIFEST.sha256").write_text("".join(f"{digest(p)}  {p.relative_to(backup)}\n" for p in files))
    for name in ("operational.sha256","MANIFEST.sha256"):
        with (backup/name).open("rb") as f: os.fsync(f.fileno())
    syncdir(backup)
    tx=Transaction(root,stage,uid,gid)
    tx.require_old()
    for path,h in protected.items(): require(digest(Path(path))==h,f"Dato modificato durante backup: {path}")
    print(f"[OK] Backup applicativo: {len(OLD)} file presenti, {len(NEW)-len(OLD)} assenti.")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","upgrade","rollback","verify"))
    parser.add_argument("stage",type=Path)
    args=parser.parse_args(); os.umask(0o077)
    try:
        require(os.geteuid()==0 and os.getegid()==0,"Richiesto root:root")
        s=args.stage
        require(s.parent==Path("/var/lib/sysguard") and re.fullmatch(r"phase243-final\.[A-Za-z0-9]+",s.name),"Staging non ammesso")
        trusted_chain(s,Path("/"),0,0)
        require(stat.S_IMODE(s.lstat().st_mode)==0o700,"Staging non privato")
        lockdir=Path("/run/sysguard")
        trusted_chain(lockdir.parent,Path("/"),0,0)
        try:
            lockdir.mkdir(mode=0o700)
        except FileExistsError:
            pass
        trusted_chain(lockdir,Path("/"),0,0)
        require(stat.S_IMODE(lockdir.lstat().st_mode)==0o700,"Directory lock non privata")
        lock=lockdir/"sysguard.lock"
        fd=os.open(lock,os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==st.st_gid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,"Lock non fidato")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            current=lock.lstat()
            require((st.st_dev,st.st_ino)==(current.st_dev,current.st_ino),"Lock sostituito")
            runtime_check(Path("/"),BASE_RUNTIME,0,0,changed=False)
            if args.action=="prepare":
                runtime_check(Path("/"),BASE_RUNTIME,0,0)
                prepare(Path("/"),s,0,0)
                print("[OK] Backup verificato; nessun file operativo modificato.")
                return 0
            trusted_chain(s/"deploy-backup",s,0,0)
            meta(s/"deploy-backup/MANIFEST.sha256",0,0)
            meta(s/"deploy-backup/operational.sha256",0,0)
            subprocess.run(["/usr/bin/sha256sum","-c","MANIFEST.sha256"],cwd=s/"deploy-backup",check=True)
            protected=s/"deploy-backup/operational.sha256"
            subprocess.run(["/usr/bin/sha256sum","-c",str(protected)],check=True)
            before=protected_snapshot(Path("/"))
            transaction=Transaction(Path("/"),s,0,0)
            if args.action=="upgrade":
                runtime_check(Path("/"),BASE_RUNTIME,0,0)
                transaction.upgrade()
            elif args.action=="rollback": transaction.rollback()
            else: transaction.verify_installed()
            runtime_check(Path("/"),BASE_RUNTIME if args.action=="rollback" else TARGET_RUNTIME,0,0)
            require(protected_snapshot(Path("/"))==before,"Dati operativi modificati durante manutenzione")
            subprocess.run(["/usr/bin/sha256sum","-c",str(protected)],check=True)
            print("[OK] Configurazioni, database e profili preservati.")
            print("Journal:",transaction.journal)
        finally: os.close(fd)
        print("[OK] Lock rilasciato.")
        return 0
    except (OSError,ValueError,TypeError,Refused,subprocess.CalledProcessError) as exc:
        print("[ERROR]",exc,file=sys.stderr)
        print("Non ripetere alla cieca: verificare backup e journal.",file=sys.stderr)
        return 1
if __name__=="__main__": sys.exit(main())
