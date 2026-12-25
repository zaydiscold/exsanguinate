#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#define F __attribute__((noinline,visibility("default")))
typedef struct { unsigned short id; unsigned char kind, flags; int val[3]; struct { float x, y; } pos; long next; } item;
static const char *const names[] = {"zero","one","two","three","four","five"};
static unsigned char seen[64];
long total;
F int abs_(int x){return x<0?-x:x;}
F int sign(long x){return (x>0)-(x<0);}
F int ilog2(unsigned x){int r=-1;while(x){x>>=1;r++;}return r;}
F unsigned isqrt(unsigned x){unsigned r=0,b=1u<<30;while(b>x)b>>=2;while(b){if(x>=r+b){x-=r+b;r=(r>>1)+b;}else r>>=1;b>>=2;}return r;}
F uint64_t powmod(uint64_t b,uint32_t e,uint32_t m){uint64_t r=1;if(!m)return 0;b%=m;while(e){if(e&1)r=r*b%m;b=b*b%m;e>>=1;}return r;}
F int days(int m,int leap){switch(m){case 4:case 6:case 9:case 11:return 30;case 2:return leap?29:28;case 1:case 3:case 5:case 7:case 8:case 10:case 12:return 31;}return 0;}
F int weekday(int y,int m,int d){static const char t[]={0,3,2,5,0,3,5,1,4,6,2,4};if(m<1||m>12)return -1;y-=m<3;return (y+y/4-y/100+y/400+t[m-1]+d)%7;}
F int item_sum(const item*p,int n){int s=0;for(int i=0;i<n&&i<20;i++){if(p[i].flags&1)continue;s+=p[i].id*p[i].kind+p[i].val[1]-p[i].val[2];}return s;}
F void item_move(item*p,float dx,float dy){p->pos.x+=dx;p->pos.y-=dy;p->flags|=4;p->val[0]++;}
F float item_len(const item*p){return p->pos.x*p->pos.x+p->pos.y*p->pos.y;}
F const char*name_of(int i){return i<0||i>5?"many":names[i];}
F int name_len(int i){const char*s=name_of(i);int n=0;while(s[n])n++;return n;}
F int hexval(int c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;}
F long parse_hex(const char*s){long v=0;int d;if(s[0]=='0'&&(s[1]|32)=='x')s+=2;while((d=hexval((unsigned char)*s))>=0){v=v<<4|d;s++;}return v;}
F int utf8(const unsigned char*s,int*out){if(s[0]<0x80){*out=s[0];return 1;}if((s[0]&0xE0)==0xC0&&(s[1]&0xC0)==0x80){*out=(s[0]&31)<<6|(s[1]&63);return 2;}if((s[0]&0xF0)==0xE0){*out=(s[0]&15)<<12|(s[1]&63)<<6|(s[2]&63);return 3;}*out=0xFFFD;return 1;}
F int rle(const unsigned char*p,int n,unsigned char*o){int k=0;for(int i=0;i<n;){int j=i;while(j<n&&p[j]==p[i]&&j-i<255)j++;o[k++]=j-i;o[k++]=p[i];i=j;}return k;}
F void bubble(short*a,int n){int sw;do{sw=0;for(int i=1;i<n;i++)if(a[i-1]>a[i]){short t=a[i];a[i]=a[i-1];a[i-1]=t;sw=1;}}while(sw);}
F void heap_down(int*a,int n,int i){for(;;){int l=2*i+1,m=i;if(l<n&&a[l]>a[m])m=l;if(l+1<n&&a[l+1]>a[m])m=l+1;if(m==i)return;int t=a[i];a[i]=a[m];a[m]=t;i=m;}}
F void heap_sort(int*a,int n){for(int i=n/2-1;i>=0;i--)heap_down(a,n,i);for(int i=n-1;i>0;i--){int t=a[0];a[0]=a[i];a[i]=t;heap_down(a,i,0);}}
F int partition_(int*a,int lo,int hi){if(lo<0||hi>200||lo>=hi)return -1;int p=a[hi],i=lo;for(int j=lo;j<hi;j++)if(a[j]<p){int t=a[i];a[i]=a[j];a[j]=t;i++;}int t=a[i];a[i]=a[hi];a[hi]=t;return i;}
F double newton(double x){double r=x>1?x:1;if(x<0)return -1;for(int i=0;i<30;i++)r=0.5*(r+x/r);return r;}
F double horner(const double*c,int n,double x){double r=0;while(n-->0)r=r*x+c[n];return r;}
F int quad(double a,double b,double c){double d=b*b-4*a*c;return d<0?0:d==0?1:2;}
F double clampd(double x,double lo,double hi){if(x<lo)return lo;if(x>hi)return hi;return x;}
F float mean3(float a,float b,float c){return (a+b+c)/3.0f;}
F long round_to(long x,long m){if(m<=0)return x;long r=x%m;return r*2<m?x-r:x-r+m;}
F int mark(unsigned i){i&=511;int was=seen[i>>3]>>(i&7)&1;seen[i>>3]|=1<<(i&7);total+=i;return was;}
F unsigned adler(const unsigned char*p,int n){unsigned a=1,b=0;for(int i=0;i<n;i++){a=(a+p[i])%65521;b=(b+a)%65521;}return b<<16|a;}
F uint64_t murmur(uint64_t h){h^=h>>33;h*=0xff51afd7ed558ccdULL;h^=h>>33;h*=0xc4ceb9fe1a85ec53ULL;return h^h>>33;}
F int balanced(const char*s){int d=0,q=0;for(;*s;s++){if(*s=='"')q=!q;if(q)continue;if(*s=='a')d++;else if(*s=='b'&&--d<0)return 0;}return d==0&&!q;}
F int edit(const char*a,const char*b){int row[17];int n=0;while(b[n]&&n<16)n++;for(int i=0;i<=n;i++)row[i]=i;for(int i=1;*a&&i<16;a++,i++){int prev=row[0];row[0]=i;for(int j=1;j<=n;j++){int t=row[j];int c=prev+(*a!=b[j-1]);if(row[j]+1<c)c=row[j]+1;if(row[j-1]+1<c)c=row[j-1]+1;row[j]=c;prev=t;}}return row[n];}
F int eval(const unsigned char*p,int n){int st[8]={0},sp=0;for(int i=0;i<n;i++){int c=p[i]&7;if(c<4){if(sp<8)st[sp++]=p[i]>>3;}else if(sp>=2){int b=st[--sp],a=st[--sp];switch(c){case 4:a+=b;break;case 5:a-=b;break;case 6:a*=b;break;default:a=b?a%b:0;}st[sp++]=a;}}return sp?st[sp-1]:-1;}
F void upper(char*s){for(;*s;s++)if(*s>='a'&&*s<='z')*s-=32;}
F int words(const char*s){int in=0,n=0;while(*s){if(*s==' '||*s=='\n')in=0;else if(!in){in=1;n++;}s++;}return n;}
F int find(const char*h,const char*n){for(int i=0;h[i];i++){int j=0;while(n[j]&&h[i+j]==n[j])j++;if(!n[j])return i;}return -1;}
F int popmax(int*a,int*n){if(*n<=0||*n>100)return -1;int m=0;for(int i=1;i<*n;i++)if(a[i]>a[m])m=i;int v=a[m];a[m]=a[--*n];return v;}
F int64_t acc(const int*a,int n){int64_t s=0;for(int i=0;i<n;i++)s+=(int64_t)a[i]*a[i];return s;}
F uint8_t gray(uint8_t x){return x^(x>>1);}
F int bits(uint64_t x){int n=0;for(int i=0;i<64;i+=8)n+=(x>>i&0xff)>127;return n;}
F int ack(int m,int n){if(m<0||n<0||m>2||n>10)return -1;return m==0?n+1:n==0?ack(m-1,1):ack(m-1,ack(m,n-1));}
F int even(int n);
F int odd(int n){return n<=0||n>60?0:even(n-1);}
F int even(int n){return n<=0||n>60?n==0:odd(n-1);}
F void transpose(int*a,int n){if(n>16)n=16;for(int i=0;i<n;i++)for(int j=i+1;j<n;j++){int t=a[i*n+j];a[i*n+j]=a[j*n+i];a[j*n+i]=t;}}
F int copyout(char*d,const char*s,int n){if(n<=0||n>100)return 0;memcpy(d,s,n);d[n]=0;return (int)strlen(d);}
F int cmpstr(const char*a,const char*b){return strcmp(a,b)<0?-1:strncmp(a,b,4)>0;}
F int xorbuf(uint32_t*p,int n,uint32_t k){int i;for(i=0;i+4<=n;i+=4){p[i]^=k;p[i+1]^=k<<1;p[i+2]^=k<<2;p[i+3]^=k<<3;}for(;i<n;i++)p[i]^=~k;return i;}
F int thresh(const float*p,int n,float t){int c=0;for(int i=0;i<n;i++)if(p[i]>t)c++;return c;}
F double dot(const double*a,const double*b,int n){double s=0;for(int i=0;i<n;i++)s+=a[i]*b[i];return s;}
F int mixed(int a,long b,double c,float d){return (int)(a+b)+(c>d);}
F unsigned fields(unsigned x){return (x&15)<<28|(x>>4&255)<<12|(x>>20);}
F short sat16(int x){return x>32767?32767:x<-32768?-32768:x;}
