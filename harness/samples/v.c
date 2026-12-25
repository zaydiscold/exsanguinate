#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#define F __attribute__((noinline,visibility("default")))
typedef struct { long a, b; } two; typedef struct { double x, y; } vec;
typedef int (*op)(int,int);
static int add(int a,int b){return a+b;} static int sub(int a,int b){return a-b;} static int mul(int a,int b){return a*b;}
static int down(const void*a,const void*b){int x=*(const int*)a,y=*(const int*)b;return (y>x)-(y<x);}
static const op ops[]={add,sub,mul};
static double half(double x){return x/2;} static double twice(double x){return x*2;}
F int p1(char*o,int a,int b){return snprintf(o,64,"%d-%d",a,b);}
F int p2(char*o,const char*s,double x,int n){return snprintf(o,64,"%.8s|%.3f|%x",s,x,n);}
F int p3(char*o,int a,int b,int c,int d,int e){return sprintf(o,"%d %d %d %d %d %c",a,b,c,d,e,'A'+(a&7));}
F int p4(char*o,double a,double b){return sprintf(o,"%g,%g,%d%%",a,b,(int)(a>b));}
F int p5(char*o,long v){if(v<0)return sprintf(o,"neg %ld",-v);return sprintf(o,"%*d",(int)(v&15),7);}
F int apply(int i,int a,int b){return i<0||i>2?-1:ops[i](a,b);}
F double applyf(int k,double x){double(*f)(double)=k&1?half:twice;return f(x)+1;}
F int sortdown(int*a,int n){if(n<0||n>50)return 0;qsort(a,n,4,down);return a[0];}
F __attribute__((noinline)) two divide(long a,long b){two r={0,0};if(b>0){r.a=a/b;r.b=a%b;}return r;}
F long usediv(long a,long b){two r=divide(a,b);return r.a*1000+r.b;}
F int digits(char*o,unsigned n){char t[12];int k=0;do{t[k++]='0'+n%10;n/=10;}while(n);for(int i=0;i<k;i++)o[i]=t[k-1-i];o[k]=0;return k;}
F long manyargs(long a,long b,long c,long d,long e,long f,long g,long h,long i,long j){return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h+9*i+10*j;}
F long callmany(long a,long b){return manyargs(a,b,a+1,b+1,a+2,b+2,a+3,b+3,a+4,b+4);}
F int tok(char*s,int*out){int n=0;char*e;while(n<8){long v=strtol(s,&e,10);if(e==s)break;out[n++]=(int)v;s=e;}return n;}
F char*dupe(const char*s,char*o){size_t n=strlen(s);char*p=malloc(n+1);if(!p)return 0;memcpy(p,s,n+1);for(size_t i=0;i<n;i++)p[i]^=1;memcpy(o,p,n<32?n:32);free(p);return o;}
