#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#define F __attribute__((noinline,visibility("default")))
typedef struct { int a; short b; char c; long d; double e; } rec;
static int table[16] = {3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3};
int counter = 7;
F int add3(int a,int b,int c){return a+b*3-c;}
F long mix64(long a,long b){a^=b>>7;a*=0x9E3779B97F4A7C15L;return a^(a>>31);}
F unsigned udivmod(unsigned a,unsigned b){return b? a/b+a%b : 0;}
F int sdiv7(int a){return a/7;}
F int smod10(int a){return a%10;}
F int max3(int a,int b,int c){int m=a>b?a:b;return m>c?m:c;}
F int sum(const int*p,int n){int s=0;for(int i=0;i<n;i++)s+=p[i];return s;}
F size_t slen(const char*s){size_t n=0;while(s[n])n++;return n;}
F int scmp(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return (unsigned char)*a-(unsigned char)*b;}
F void rev(char*p,int n){for(int i=0,j=n-1;i<j;i++,j--){char t=p[i];p[i]=p[j];p[j]=t;}}
F void isort(int*a,int n){for(int i=1;i<n;i++){int k=a[i],j=i-1;while(j>=0&&a[j]>k){a[j+1]=a[j];j--;}a[j+1]=k;}}
F int bsearch_(const int*a,int n,int x){int l=0,h=n-1;while(l<=h){int m=(l+h)/2;if(a[m]==x)return m;if(a[m]<x)l=m+1;else h=m-1;}return -1;}
F int gcd(int a,int b){while(b){int t=a%b;a=b;b=t;}return a;}
F unsigned long fact(unsigned n){return n<2?1:n*fact(n-1);}
F int fib(int n){if(n>20)n=20;return n<2?n:fib(n-1)+fib(n-2);}
F int sw(int x){switch(x){case 0:return 10;case 1:return 25;case 2:return 3;case 3:return 99;case 4:return -5;case 5:return 1000;case 7:return 8;default:return x*2;}}
F int swc(int x,int*p){switch(x&7){case 0:p[0]++;break;case 1:p[1]+=x;case 2:p[2]^=x;break;case 3:p[3]=p[0]-p[1];break;case 4:p[4]*=3;break;case 5:p[5]=~p[5];break;default:p[6]=x;}return p[0]+p[2];}
F int vowels(const char*s){int n=0;for(;*s;s++)switch(*s){case 'a':case 'e':case 'i':case 'o':case 'u':n++;}return n;}
F unsigned crc(const unsigned char*p,int n){unsigned c=~0u;while(n-->0){c^=*p++;for(int k=0;k<8;k++)c=c&1?(c>>1)^0xEDB88320u:c>>1;}return ~c;}
F uint32_t fnv(const char*s){uint32_t h=2166136261u;while(*s){h^=(uint8_t)*s++;h*=16777619u;}return h;}
F int popc(unsigned x){int n=0;while(x){x&=x-1;n++;}return n;}
F uint32_t rotl(uint32_t x,int k){return (x<<(k&31))|(x>>((32-k)&31));}
F uint32_t bswap(uint32_t x){return (x>>24)|((x>>8)&0xff00)|((x<<8)&0xff0000)|(x<<24);}
F int rec_sum(rec*r){return r->a+r->b+r->c+(int)r->d;}
F void rec_set(rec*r,int x){r->a=x;r->b=(short)(x>>3);r->c=(char)x;r->d=(long)x*x;r->e=x*0.5;}
F double poly(double x){return ((2.0*x-3.5)*x+1.25)*x-7.0;}
F double avg(const double*p,int n){double s=0;for(int i=0;i<n;i++)s+=p[i];return n?s/n:0;}
F float lerp(float a,float b,float t){return a+(b-a)*t;}
F int fcmp(double a,double b){return a<b?-1:a>b?1:0;}
F int dtoi(double x){return (int)(x*2);}
F double itod(int a,long b){return a+(double)b;}
F double hyp(double a,double b){return a*a+b*b>100?a-b:a+b;}
F int glob(int d){counter+=d;return counter*table[d&15];}
F int tab(int i){return i>=0&&i<16?table[i]:-1;}
F int collatz(int n){int c=0;if(n<1)return 0;while(n!=1&&c<200){n=n&1?3*n+1:n/2;c++;}return c;}
F int prime(int n){if(n<2)return 0;for(int i=2;i*i<=n&&i<5000;i++)if(n%i==0)return 0;return 1;}
F void matmul(int*c,const int*a,const int*b){for(int i=0;i<4;i++)for(int j=0;j<4;j++){int s=0;for(int k=0;k<4;k++)s+=a[i*4+k]*b[k*4+j];c[i*4+j]=s;}}
F int atoi_(const char*s){int n=0,g=1;while(*s==' ')s++;if(*s=='-'){g=-1;s++;}while(*s>='0'&&*s<='9')n=n*10+*s++-'0';return n*g;}
F int itoa_(int v,char*o){char b[16];int n=0,k=0;unsigned u=v<0?-(unsigned)v:v;do{b[n++]='0'+u%10;u/=10;}while(u);if(v<0)o[k++]='-';while(n)o[k++]=b[--n];o[k]=0;return k;}
F int nest(int a,int b){int r=0;for(int i=0;i<(a&15);i++){if(i==b)continue;for(int j=i;j<10;j++){if(j*i>40)break;if(((i+j)&3)==1)r+=j;else r^=i;}}return r;}
F int logic(int a,int b,int c){if((a>0&&b>0)||(c<0&&a!=b))return a|b;if(!(a&1)||c==5)return b-c;return 0;}
F char *cpy(char*d,const char*s){char*r=d;while((*d++=*s++));return r;}
F long ptrdiff(char*a,char*b){return b-a;}
F int calls(const char*a){return (int)strlen(a)+slen(a)*2+sum(table,8);}
F short narrow(short a,signed char b){return (short)(a*b);}
F unsigned char satu(int x){return x<0?0:x>255?255:x;}
F long clampl(long x,long lo,long hi){return x<lo?lo:x>hi?hi:x;}
F int list(int*next,int start){int n=0,i=start&31;while(n<64&&i>=0&&i<32){int t=next[i];next[i]=-1;i=t;n++;}return n;}
F int state(const char*s){int st=0,c=0;for(;*s;s++){if(st==0){if(*s=='"')st=1;else if(*s=='#')st=2;else c++;}else if(st==1){if(*s=='\\'&&s[1])s++;else if(*s=='"')st=0;}else if(*s=='\n')st=0;}return c*4+st;}
F int many(int a,int b,int c,int d,int e,int f){return a-b*c+d%((e&7)+1)-f;}
F uint64_t mulhi(uint64_t a,uint64_t b){return (uint64_t)(((unsigned __int128)a*b)>>64);}
F int histo(const unsigned char*p,int n){int h[16]={0};for(int i=0;i<n;i++)h[p[i]&15]++;int m=0;for(int i=0;i<16;i++)if(h[i]>h[m])m=i;return m*1000+h[m];}
F void fill(int*p,int v,int n){for(int i=0;i<n;i++)p[i]=v+i;}
F int locals(int a,int b){int x[4]={a,b,a+b,a-b};int*p=&x[(a^b)&3];*p+=5;return x[0]^x[1]^x[2]^x[3];}
F void swapp(long*a,long*b){long t=*a;*a=*b;*b=t;}
F int thrcmp(const void*a,const void*b){int x=*(const int*)a,y=*(const int*)b;return (x>y)-(x<y);}
F void srt(int*a,int n){if(n>0&&n<64)qsort(a,n,4,thrcmp);}
F int fmt(char*o,int a){return snprintf(o,32,"v=%d",a);}
