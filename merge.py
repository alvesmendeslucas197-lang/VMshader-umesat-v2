import sys,struct,zipfile,glob,os,re
P=lambda f,*a:struct.pack('<'+f,*a)
U=lambda f,b,o:struct.unpack_from('<'+f,b,o)
NONE=0xffffffff
def patch(x):
    ch=[];o=8
    while o<len(x):
        t,h,s=U('HHI',x,o);ch.append(bytearray(x[o:o+s]));o+=s
    sp=ch[0];n,ns_,fl,start,_=U('IIIII',sp,8);assert ns_==0
    u8=bool(fl&256);S=[]
    for i in range(n):
        p=start+U('I',sp,28+4*i)[0]
        if u8:
            p+=2 if sp[p]&128 else 1
            l=sp[p];p+=1
            if l&128:l=((l&127)<<8)|sp[p];p+=1
            S.append(sp[p:p+l].decode('utf-8','surrogatepass'))
        else:
            l=U('H',sp,p)[0];p+=2
            if l&0x8000:l=((l&0x7fff)<<16)|U('H',sp,p)[0];p+=2
            S.append(sp[p:p+2*l].decode('utf-16le','surrogatepass'))
    R=[U('I',ch[1],8+4*i)[0] for i in range((len(ch[1])-8)//4)]
    A={'name':0x01010003,'exported':0x01010010,'authorities':0x01010018,'value':0x01010024,'foregroundServiceType':0x01010599}
    miss=sorted([k for k,v in A.items() if v not in R],key=A.get)
    cut=len(R);k=len(miss)
    sh=lambda i:i if i==NONE or i<cut else i+k
    def edit(c,off):
        c[off:off+4]=P('I',sh(U('I',c,off)[0]))
    for c in ch[2:]:
        t=U('H',c,0)[0];edit(c,12)
        if t in(0x100,0x101,0x103):edit(c,16);edit(c,20)
        elif t==0x102:
            edit(c,16);edit(c,20)
            st,sz,cnt=U('HHH',c,24)
            for a in range(cnt):
                q=16+st+a*sz
                for d in(0,4,8):edit(c,q+d)
                if c[q+15]==3:edit(c,q+16)
        else:raise SystemExit('chunk inesperado %x'%t)
    S[cut:cut]=miss;R+=[A[m] for m in miss]
    def s(v):
        if v not in S:S.append(v)
        return S.index(v)
    aidx={key:R.index(v) for key,v in A.items()}
    andr=s('http://schemas.android.com/apk/res/android')
    def el(tag,attrs,line=0):
        body=b''
        for key,val in sorted(attrs,key=lambda a:A[a[0]]):
            if isinstance(val,bool):body+=P('IIIHBBI',andr,aidx[key],NONE,8,0,0x12,NONE if val else 0)
            elif isinstance(val,int):body+=P('IIIHBBI',andr,aidx[key],NONE,8,0,0x11,val)
            else:body+=P('IIIHBBI',andr,aidx[key],s(val),8,0,3,s(val))
        a=P('HHIIIIIHHHHHH',0x102,16,36+len(body),line,NONE,NONE,s(tag),20,20,len(attrs),0,0,0)+body
        return bytearray(a)
    end=lambda tag:bytearray(P('HHIIIII',0x103,16,24,0,NONE,NONE,s(tag)))
    name=lambda c:S[U('I',c,20)[0]]
    have=set();pkg=None
    for c in ch[2:]:
        if U('H',c,0)[0]==0x102:
            st,sz,cnt=U('HHH',c,24)
            for a in range(cnt):
                q=16+st+a*sz;nm=S[U('I',c,q+4)[0]];raw=U('I',c,q+8)[0]
                if name(c)=='manifest' and nm=='package':pkg=S[raw]
                if name(c)=='uses-permission' and raw!=NONE:have.add(S[raw])
    assert pkg
    new=[]
    for c in ch[2:]:
        t=U('H',c,0)[0]
        if t==0x102 and name(c)=='application':
            for p in ['SYSTEM_ALERT_WINDOW','FOREGROUND_SERVICE','FOREGROUND_SERVICE_SPECIAL_USE']:
                p='android.permission.'+p
                if p not in have:new+=[el('uses-permission',[('name',p)]),end('uses-permission')]
        if t==0x103 and name(c)=='application':
            new+=[el('provider',[('name','com.vmshader.app.BootProvider'),('exported',False),('authorities',pkg+'.vmshader')]),end('provider'),
              el('service',[('name','com.vmshader.app.ShaderOverlayService'),('exported',False),('foregroundServiceType',0x40000000)]),
              el('property',[('name','android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE'),('value','shader_window')]),end('property'),end('service')]
        new.append(c)
    data=b'';offs=[]
    def ln(l):
        return bytes([(l>>8)|128,l&255]) if l>127 else bytes([l])
    for v in S:
        offs.append(len(data))
        if u8:
            b=v.encode('utf-8','surrogatepass');data+=ln(len(v.encode('utf-16le','surrogatepass'))//2)+ln(len(b))+b+b'\0'
        else:
            b=v.encode('utf-16le','surrogatepass');data+=P('H',len(b)//2)+b+b'\0\0'
    data+=bytes(-len(data)%4)
    st=28+4*len(S)
    pool=P('HHIIIIII',1,28,st+len(data),len(S),0,fl&~1,st,0)+b''.join(P('I',i) for i in offs)+data
    rm=P('HHI',0x180,8,8+4*len(R))+b''.join(P('I',i) for i in R)
    body=pool+rm+b''.join(bytes(c) for c in new)
    return P('HHI',3,8,8+len(body))+body

def main(src,dst):
    zi=zipfile.ZipFile(src);names=zi.namelist()
    with zipfile.ZipFile(dst,'w') as zo:
        for i in zi.infolist():
            u=i.filename.upper()
            if u.startswith('META-INF/') and (u.endswith(('.SF','.RSA','.DSA','.EC')) or u=='META-INF/MANIFEST.MF'):continue
            d=zi.read(i)
            if i.filename=='AndroidManifest.xml':d=patch(d)
            zo.writestr(i.filename,d,compress_type=i.compress_type)
        n=2
        for dex in sorted(glob.glob('dex/classes*.dex')):
            while 'classes%d.dex'%n in names:n+=1
            zo.write(dex,'classes%d.dex'%n,compress_type=zipfile.ZIP_DEFLATED);n+=1
        for root,_,files in os.walk('assets'):
            for f in files:
                p=os.path.join(root,f).replace(os.sep,'/')
                assert p not in names,p
                zo.write(p,p,compress_type=zipfile.ZIP_DEFLATED)
if __name__=='__main__':main(*sys.argv[1:])
