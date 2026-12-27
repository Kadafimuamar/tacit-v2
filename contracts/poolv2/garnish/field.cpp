// Portable WebAssembly field kernel. Fr Montgomery form, R = 2^256.
using u32=unsigned; using u64=unsigned long long;
constexpr int n=8192,m=262144,d=8448;
struct F {u32 a[8];};
constexpr F P={{1,0xffffffff,0xfffe5bfe,0x53bda402,0x09a1d805,0x3339d808,0x299d7d48,0x73eda753}};
F one,R2;
inline F sub(F a,F b,u32 &borrow){
 u64 t=0;
 #pragma clang loop unroll(full)
 for(int i=0;i<8;i++){t=u64(a.a[i])-b.a[i]-(t>>63);a.a[i]=t;}
 borrow=t>>63;return a;
}
inline F plusRaw(F a,F b){
 u64 t=0;
 #pragma clang loop unroll(full)
 for(int i=0;i<8;i++){t=u64(a.a[i])+b.a[i]+(t>>32);a.a[i]=t;}
 return a;
}
F operator+(F a,F b){F x=plusRaw(a,b);u32 br;F y=sub(x,P,br);return br?x:y;}
F operator-(F a,F b){u32 br;F x=sub(a,b,br);return br?plusRaw(x,P):x;}
F operator*(const F& a,const F& b){
 F v={};
 #pragma clang loop unroll(full)
 for(int i=0;i<8;i++){
  u64 c=0;
  #pragma clang loop unroll(full)
  for(int j=0;j<8;j++){c=u64(a.a[i])*b.a[j]+v.a[j]+(c>>32);v.a[j]=c;}
  u32 k=0-v.a[0];u64 r=u64(k)+v.a[0];
  #pragma clang loop unroll(full)
  for(int j=1;j<8;j++){r=u64(k)*P.a[j]+v.a[j]+(r>>32);v.a[j-1]=r;}
  v.a[7]=(c>>32)+(r>>32);
 }
 u32 br;F z=sub(v,P,br);return br?v:z;
}
F sq(F x){return x*x;}
F powf0(F x,int e){F y=one;while(e){if(e&1)y=y*x;x=x*x;e>>=1;}return y;}
bool nz(F a){u32 v=0;for(auto x:a.a)v|=x;return v!=0;}
F inv(F x){
 if(!nz(x))__builtin_trap();
 F y=one;u32 br;F e=sub(P,F{{2}},br);
 for(int i=254;i>=0;i--){y=sq(y);if((e.a[i/32]>>(i%32))&1)y=y*x;}return y;
}
F flip(F a){F b;for(int i=0;i<8;i++)b.a[i]=__builtin_bswap32(a.a[7-i]);return b;}
F raw(F a){return flip(a*F{{1}});}
#define API extern "C" __attribute__((visibility("default")))
constexpr int L=65536, step=m/L, workers=8;
using Byte=unsigned char;
extern "C" void keccak(const void*,int,void*);
struct H{u32 a[7];};
F io[n*19],coeff[32][d],cols[25][L],omega[m],scale[L],rev[L],tmp[m],prefix[L],zbuf[L],pi[L],pub[8],diag[4],xdom[L],rnd[11008];
union Scratch {F work[workers][6][n]; F fri[m+m/8+m/64];} scratch;
H trees[4][2*m],fris[2*(m/8+m/64+m/256)];
F shifts[32][d];
int used=0;
API F* buffer(){return io;}
API H* tree(int t){
 if(t<4)return trees[t];
 return fris+(t==4?0:t==5?m/4:m/4+m/32);
}
API F* flat(int t){return scratch.fri+(t==4?0:t==5?m:m+m/8);}
inline H digest(const void* p,int len){u32 out[8];keccak(p,len,out);H h;__builtin_memcpy(h.a,out,28);return h;}
API void parents(int t,int low,int high){
 H* a=tree(t);for(int i=high-1;i>=low;i--){u32 pair[16]={};__builtin_memcpy(pair,a+2*i,28);__builtin_memcpy(pair+8,a+2*i+1,28);a[i]=digest(pair,64);}
}
API void top(int t,int width){
 for(int i=width/2;i;i>>=1)parents(t,i,2*i);
}
void batch(F* a,int size){
 F v=one;for(int i=0;i<size;i++){prefix[i]=v;v=v*a[i];}v=inv(v);
 for(int i=size-1;i>=0;i--){F x=a[i];a[i]=v*prefix[i];v=v*x;}
}
void fft(F* a,int size,bool back){
 for(int i=1,j=0;i<size;i++){int bit=size>>1;for(;j&bit;bit>>=1)j^=bit;j^=bit;if(i<j){F x=a[i];a[i]=a[j];a[j]=x;}}
 for(int s=1;s<size;s*=2)for(int i=0;i<size;i+=s*2)for(int j=0;j<s;j++){
  int k=j*(m/(2*s));F u=a[i+j],v=a[i+j+s]*omega[back?(-k)&(m-1):k];a[i+j]=u+v;a[i+j+s]=u-v;
 }
 if(back){F t=inv(F{{u32(size)}}*R2);for(int i=0;i<size;i++)a[i]=a[i]*t;}
}
F load(int i){return flip(io[i])*R2;}
void blind(int col){for(int j=0;j<256;j++){F x=rnd[used++];coeff[col][j]=coeff[col][j]-x;coeff[col][j+n]=x;}}
API void init(){
 one=F{{1}};for(int i=0;i<256;i++)one=one+one;R2=one;for(int i=0;i<256;i++)R2=R2+R2;
 F w=load(0),s=load(1),t=inv(s);for(int i=0;i<4;i++)diag[i]=load(2+i);
 omega[0]=scale[0]=rev[0]=one;
 for(int i=1;i<m;i++)omega[i]=omega[i-1]*w;
 for(int i=1;i<L;i++){scale[i]=scale[i-1]*s;rev[i]=rev[i-1]*t;}
 for(int i=0;i<L;i++)xdom[i]=omega[i*step]*s;
}
API void precompute(int lo,int hi){
 for(int j=lo;j<hi;j++){
  F x=scale[1]*omega[j];shifts[j][0]=one;
  for(int i=1;i<d;i++)shifts[j][i]=shifts[j][i-1]*x;
 }
}
API void fixed(int lo,int hi){
 for(int j=lo;j<hi;j++){
  for(int i=0;i<n;i++)coeff[j][i]=load(i*19+j);
  fft(coeff[j],n,true);
 }
}
// Each residue modulo 64 gives an independent n-point FFT. Wrap only
// the 256 high masking coefficients, after the coset scaling.
void coset(F* out,int col,int j){
 const F *s=shifts[j],*c=coeff[col];
 for(int k=0;k<n;k++)out[k]=c[k]*s[k];
 if(col>=19)for(int k=n;k<d;k++)out[k-n]=out[k-n]+c[k]*s[k];
 fft(out,n,false);
}
API void fixedStripe(int block,int lo,int hi){
 for(int j=lo;j<hi;j++)for(int c=0;c<19;c++)coset(&cols[c][n*j],c,block+step*j);
}
API void fixedLeaves(int block,int lo,int hi){
 for(int i=lo;i<hi;i++){
  F row[19];for(int c=0;c<19;c++)row[c]=raw(cols[c][i]);
  int k=block+step*((i/n)+8*(i%n));
  trees[0][m+k]=digest(row,608);
 }
}
API void witness(){
 used=0;for(int i=0;i<11008;i++)rnd[i]=load(n*4+8+i);
 for(int j=0;j<4;j++){
  for(int i=0;i<n;i++)coeff[19+j][i]=load(4*i+j);
  fft(coeff[19+j],n,true);blind(19+j);
 }
 for(int i=0;i<8;i++)pub[i]=load(4*n+i);
 for(int i=0;i<d;i++)coeff[23][i]=rnd[used++];
}
API void stripe(int id,int t,int lo,int hi){
 const int first=t==1?19:t==2?24:25, count=t==1?5:t==2?1:6;
 auto work=scratch.work[id];
 for(int j=lo;j<hi;j++){
  if(t==4){coset(work[0],31,j);for(int i=0;i<n;i++)tmp[j+32*i]=work[0][i];continue;}
  for(int c=0;c<count;c++){
   coset(work[c],first+c,j);
   if(t<3 && j%step==0 && first+c!=23)
    __builtin_memcpy(cols[first+c]+(j/step)*n,work[c],n*sizeof(F));
  }
  for(int i=0;i<n;i++){
   F row[6];for(int c=0;c<count;c++)row[c]=raw(work[c][i]);
   trees[t][m+j+32*i]=digest(row,count*32);
  }
 }
}
F b,g;
API void permute(){
 b=load(0);g=load(1);
 for(int i=0;i<n;i++){
  F f=one,h=one,x=omega[32*i];
  for(int j=0;j<4;j++){
   F v=load(2+4*i+j)+g;
   f=f*(v+b*x);h=h*(v+b*load(2+4*n+4*i+j));x=x*scale[1];
  }tmp[i]=f;zbuf[i]=h;
 }
 batch(zbuf,n);F r=one;
 for(int i=0;i<n;i++){coeff[24][i]=r;r=r*tmp[i]*zbuf[i];}
 if(nz(r-one))__builtin_trap();
 fft(coeff[24],n,true);blind(24);;
}
void mix(F* lane,F* v,F sel,F* next,bool wide,bool part){
 F a=v[0],b=v[1],c=v[2],d=v[3],q[4];
 if(!wide){F t=a+b+c;q[0]=t+a;q[1]=t+b;q[2]=t+c;if(part)q[2]=q[2]+c;}
 else if(part){F t=a+b+c+d;for(int i=0;i<4;i++)q[i]=t+v[i]*diag[i];}
 else{F u=a+b,h=c+d,r=b+b+h,l=d+d+u,s=h+h,t=u+u,x=s+s+l,y=t+t+r;q[0]=l+y;q[1]=y;q[2]=r+x;q[3]=x;}
 for(int i=0;i<(wide?4:3);i++)lane[i]=lane[i]+sel*(q[i]-next[i]);
}
F van[8],alpha,invN;
API void startQ(){
 alpha=load(0);
 for(int i=0;i<L;i++){pi[i]=i<8?pub[i]:F{};zbuf[i]=xdom[i]-one;}
 fft(pi,n,true);for(int i=0;i<n;i++)pi[i]=pi[i]*scale[i];fft(pi,L,false);
 for(int j=0;j<8;j++)van[j]=inv(powf0(xdom[j],n)-one);
 batch(zbuf,L);invN=inv(F{{n}}*R2);
}
API void quotient(int lo,int hi){
 for(int i=lo;i<hi;i++){
  int k=(i/n)*n+((i+1)%n),at=(i/n)+8*(i%n);
F v[4],next[4],full[4],partial[4],lane[4]={},x=xdom[at],num=cols[24][i],den=cols[24][k];
  for(int j=0;j<4;j++){
   v[j]=cols[19+j][i];next[j]=cols[19+j][k];F t=v[j]+cols[11+j][i];
   full[j]=sq(sq(t))*t;partial[j]=j?v[j]:full[j];
   num=num*(v[j]+g+b*x);den=den*(v[j]+g+b*cols[15+j][i]);x=x*scale[1];
  }
  F r=cols[0][i]*v[0]*v[1]+cols[4][i]-pi[at];for(int j=0;j<3;j++)r=r+cols[1+j][i]*v[j];
  for(int j=0;j<6;j++)mix(lane,j%3==0?v:j%3==1?full:partial,cols[5+j][i],next,j>=3,j%3==2);
  for(int j=3;j>=0;j--)r=r*alpha+lane[j];
  tmp[at]=(r*alpha+num-den)*alpha*van[at%8]+(cols[24][i]-one)*zbuf[at]*invN;
 }
}
API void finishQ(){
 fft(tmp,L,true);
 for(int i=6*n;i<L;i++)if(nz(tmp[i]))__builtin_trap();
 for(int j=0;j<6;j++)for(int i=0;i<n;i++)coeff[25+j][i]=tmp[j*n+i]*rev[j*n+i];
 for(int j=0;j<5;j++)for(int i=0;i<256;i++){F y=rnd[used++];coeff[25+j][n+i]=y;coeff[26+j][i]=coeff[26+j][i]-y;}
}
F zv[36],z,zw,wt[67];
API void evaluate(int lo,int hi){
 F v=load(40);
 for(int i=lo;i<hi;i++){
  int j=i<31?i:i==35?24:i-12;F u={},x=i<31?v:v*omega[32];
  for(int k=d-1;k>=0;k--)u=u*x+coeff[j][k];zv[i]=u;io[i]=raw(u);
 }
}
API void weights(){
 z=load(40);zw=z*omega[32];
 F r=load(0);wt[0]=one;for(int j=1;j<67;j++)wt[j]=wt[j-1]*r;
}
API void combine(int lo,int hi){
 for(int i=lo;i<hi;i++){
  F l={},u={};
  for(int j=0;j<31;j++)l=l+coeff[j][i]*wt[j];
  for(int j=0;j<5;j++)u=u+coeff[j==4?24:19+j][i]*wt[62+j];
  coeff[31][i]=l;tmp[i]=u;
 }
}
// Synthetic division of the two linear combinations in coefficient space.
API void divide(){
 F h={},u={};
 for(int i=d-1;i>=0;i--){
  F l=coeff[31][i];coeff[31][i]=l+h*wt[31]+u;
  h=h*z+l;u=u*zw+tmp[i];
 }
}
API void openRow(int q,int idx){
 F x=omega[idx]*scale[1];
 for(int j=0;j<31;j++){
  F u={};for(int k=d-1;k>=0;k--)u=u*x+coeff[j][k];
  io[q*31+j]=raw(u);
 }
}
API void openMany(int lo,int hi){for(int i=lo;i<hi;i++)openRow(i,io[1024+i].a[0]);}
API void friLeaf(int t,int len,int k,int lo,int hi){
 int width=len/k;auto dest=flat(t);
 for(int i=lo;i<hi;i++){
  for(int j=0;j<k;j++)dest[i*k+j]=raw(tmp[i+j*width]);
  tree(t)[width+i]=digest(dest+i*k,32*k);
 }
}
API void fold(int len,int k,int lo,int hi){
 F r=load(0);int width=len/k,stride=m/len;
 F half=inv(one+one);
 for(int i=lo;i<hi;i++){
  F v[8];for(int j=0;j<k;j++)v[j]=tmp[i+j*width];
  F a=r*rev[stride];int s=stride;
  for(int l=k/2;l;l>>=1){
   for(int j=0;j<l;j++){
    F u=v[j],b=v[j+l],w=a*omega[(-(i+j*width)*s)&(m-1)];
    v[j]=((u+b)+(u-b)*w)*half;
   }
   a=sq(a);s*=2;
  }
  tmp[i]=v[0];
 }
}
API void tail(){
 fft(tmp,1024,true);
 F x=one;
 for(int i=0;i<33;i++){io[i]=raw(tmp[i]*x);x=x*rev[256];}
 for(int i=33;i<1024;i++)if(nz(tmp[i]))__builtin_trap();
}
