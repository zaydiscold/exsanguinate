#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#define F __attribute__((noinline,visibility("default")))
F long nine(long a,long b,long c,long d,long e,long f,long g,long h,long i){return (a^b)-(c^d)+(e&f)-(g|h)*3+i*i;}
F long last(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j,long k,long l){return l-k;}
F long pickn(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j,long k,long l){long v[12]={a,b,c,d,e,f,g,h,i,j,k,l};return v[(unsigned long)a%12]+v[(unsigned long)b%12]*2;}
F long loop10(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j){long s=0;for(int q=0;q<10;q++){s=s*3+a-i;a=b;b=c;c=d;d=e;e=f;f=g;g=h;h=i;i=j;j=s;}return s;}
F long max10(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j){long m=a;if(b>m)m=b;if(c>m)m=c;if(d>m)m=d;if(e>m)m=e;if(f>m)m=f;if(g>m)m=g;if(h>m)m=h;if(i>m)m=i;if(j>m)m=j;return m;}
F long setlast(long a,long b,long c,long d,long e,long f,long g,long h,long i,int*out){out[0]=(int)i;out[1]=(int)(a+h);return i-g;}
F long fwd(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j){return max10(j,i,h,g,f,e,d,c,b,a)-nine(a,c,e,g,i,b,d,f,h);}
F double mixed(long a,double x,long b,double y,long c,long d,long e,long f,long g,long h,long i){return x*a+y*b+(c-d)*(e-f)+(g+h)-i;}
F int choose(int a,int b,int c,int d,int e,int f,int g,int h,int i,int j){switch(a&7){case 0:return b;case 1:return c;case 2:return d-e;case 3:return f;case 4:return g*h;case 5:return i;case 6:return j;default:return i-j;}}
F long rec9(long n,long b,long c,long d,long e,long f,long g,long h,long i){if((n&15)==0)return i-h;return rec9((n&15)-1,c,d,e,f,g,h,i,b+n);}
