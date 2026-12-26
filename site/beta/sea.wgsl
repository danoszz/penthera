// A sea of characters with one door in it. Compute: ripples, picture, choice of character. Then one draw.
struct U{grid:vec4f,view:vec4f,quiet:vec4f,st:vec4f,hit:array<vec4f,4>}
// grid: columns, rows, cell width, cell height (device px) | view: door x, horizon y, zoom, time | quiet: text box in cells | st: open, calm, characters, dim
@group(0) @binding(0) var<uniform> u:U;
@group(0) @binding(1) var<storage,read_write> wa:array<vec2f>;
@group(0) @binding(2) var<storage,read_write> wb:array<vec2f>;
@group(0) @binding(3) var<storage,read_write> pic:array<vec4f>;
@group(0) @binding(4) var<storage,read_write> cell:array<vec4f>;
@group(0) @binding(5) var<storage,read> sig:array<vec4f>;
const N=192;const SPAN=36.;const EYE=2.7;const BACK=11.;const DW=1.9;const DH=4.7;
fn hash(p:vec2f)->f32{var q=fract(p*vec2f(.1031,.1030));q+=dot(q,q.yx+33.33);return fract((q.x+q.y)*q.x);}
fn noise(p:vec2f)->f32{let i=floor(p);let f=fract(p);let s=f*f*(3.-2.*f);return mix(mix(hash(i),hash(i+vec2f(1.,0.)),s.x),mix(hash(i+vec2f(0.,1.)),hash(i+vec2f(1.,1.)),s.x),s.y);}
fn fbm(p0:vec2f)->f32{var p=p0;var a=.5;var s=0.;for(var i=0;i<4;i++){s+=a*noise(p);p=p*2.03+vec2f(17.,9.);a*=.5;}return s;}

@compute @workgroup_size(8,8) fn ripple(@builtin(global_invocation_id) g:vec3u){
 let i=vec2i(g.xy);let k=i.y*N+i.x;let c=wa[k];
 let l=wa[i.y*N+max(i.x-1,0)].x+wa[i.y*N+min(i.x+1,N-1)].x+wa[max(i.y-1,0)*N+i.x].x+wa[min(i.y+1,N-1)*N+i.x].x;
 var v=(c.y+(l*.25-c.x)*.62)*.986;let w=(vec2f(i)/f32(N)-.5)*SPAN;
 for(var h=0;h<4;h++){let q=u.hit[h];v+=q.z*exp(-dot(w-q.xy,w-q.xy)*q.w);}
 let e=f32(min(min(i.x,N-1-i.x),min(i.y,N-1-i.y)));wb[k]=vec2f(c.x+v,v)*mix(.9,.9995,smoothstep(0.,14.,e));}
@compute @workgroup_size(8,8) fn settle(@builtin(global_invocation_id) g:vec3u){let k=i32(g.y)*N+i32(g.x);wa[k]=wb[k];}

fn rip(p:vec2f)->f32{let q=(p/SPAN+.5)*f32(N)-.5;let i=vec2i(floor(q));if(i.x<0||i.y<0||i.x>=N-1||i.y>=N-1){return 0.;}let f=fract(q);let k=i.y*N+i.x;return mix(mix(wa[k].x,wa[k+1].x,f.x),mix(wa[k+N].x,wa[k+N+1].x,f.x),f.y);}
fn sea(p0:vec2f,oct:i32)->f32{var p=p0*vec2f(.8,1.);var a=1.;var s=0.;var n=0.;var fr=1.;var ang=.9;var sp=1.1;let t=u.view.w;
 for(var i=0;i<oct;i++){let d=vec2f(sin(ang),cos(ang));let x=dot(d,p)*fr+t*sp;let w=exp(sin(x)-1.);p+=d*(-w*cos(x))*a*.32;s+=w*a;n+=a;a*=.8;fr*=1.19;sp*=1.07;ang+=2.4;}
 let far=smoothstep(.5,8.,length(p0-vec2f(0.,-.5)));return (s/n-.4)*mix(1.25,.035,u.st.y)*(.38+.62*far)+rip(p0)*.7;}

// 0 nothing, 1 the blue door, 2 the light behind it
fn door(o:vec3f,r:vec3f)->vec2f{var best=vec2f(0.,1e9);let t=-o.z/r.z;let p=o+r*t;
 if(t>.01&&abs(p.x)<DW*.5&&p.y<DH&&p.y>-1.&&u.st.x>.002){best=vec2f(2.,t);}
 let a=u.st.x*1.95;let h=vec3f(DW*.5,0.,0.);let n=vec3f(sin(a),0.,-cos(a));let d=vec3f(-cos(a),0.,-sin(a));let q=dot(h-o,n)/dot(r,n);let w=o+r*q;let s=dot(w-h,d);
 if(q>.01&&q<=best.y+.001&&s>0.&&s<DW&&w.y<DH&&w.y>-1.){best=vec2f(1.,q);}return best;}
fn sky(r:vec3f)->f32{let y=max(r.y,0.);let side=exp(-r.x*r.x*2.2);var s=.5*exp(-y*26.)*(.25+.75*side);let c=fbm(vec2f(r.x*3.2/(y+.22)+u.view.w*.035,1.6/(y+.22)));s+=smoothstep(.5,.85,c)*.5*exp(-y*2.2)*(.4+.6*side);return s*mix(1.,.45,u.st.y);}

@compute @workgroup_size(8,8) fn paint(@builtin(global_invocation_id) g:vec3u){
 let W=u32(u.grid.x)*2u;let H=u32(u.grid.y)*3u;if(g.x>=W||g.y>=H){return;}
 let px=(vec2f(g.xy)+.5)*vec2f(u.grid.z*.5,u.grid.w/3.);let full=u.grid.xy*u.grid.zw;let q=(px-full*u.view.xy)/full.y;
 let o=vec3f(0.,EYE,-BACK);let r=normalize(vec3f(q.x,-q.y,1.25*u.view.z));
 let hitd=door(o,r);var out=vec4f(0.);var ts=1e9;
 if(r.y<-.0035){let A=mix(.95,.35,u.st.y);var a=max((A-EYE)/r.y,.2);let b=min((-A-EYE)/r.y,95.);let st=(b-a)/36.;var hit=false;
  for(var i=0;i<36;i++){let p=o+r*(a+st);if(p.y<sea(p.xz,6)){hit=true;break;}a+=st;}
  if(hit||b>=95.||true){var lo=a;var hi=a+st;for(var i=0;i<5;i++){let m=(lo+hi)*.5;let p=o+r*m;if(p.y<sea(p.xz,6)){hi=m;}else{lo=m;}}ts=(lo+hi)*.5;}}
 if(hitd.x>.5&&hitd.y<ts){out=select(vec4f(0.,0.,1.,0.),vec4f(0.,1.,0.,0.),hitd.x<1.5);}
 else if(ts<1e8){let p=o+r*ts;let e=.03+ts*.006;let h=sea(p.xz,9);let n=normalize(vec3f(h-sea(p.xz+vec2f(e,0.),9),e,h-sea(p.xz+vec2f(0.,e),9)));
  var R=reflect(r,n);R.y=abs(R.y)+.004;R=normalize(R);let F=.05+.95*pow(1.-max(dot(-r,n),0.),4.);let fog=exp(-ts*.03);
  let d=door(vec3f(p.x,max(p.y,.02),p.z),R);var l=(sky(R)*1.2+.12*exp(-R.y*3.))*F*1.5;
  let L=normalize(vec3f(.1,.34,1.));l+=pow(max(dot(R,L),0.),60.)*.95*(1.-u.st.y*.8);l+=smoothstep(.12,.46,h)*.62*(1.-u.st.y);l*=mix(1.,smoothstep(-.34,.22,h)*1.15+.12,1.-u.st.y);
  l=mix(.34*exp(-p.x*p.x*.0012),l,fog);
  let front=max(-p.z,0.);let wedge=smoothstep(.35,-.25,abs(p.x+front*.12)-DW*.5-front*.2)*exp(-front*.13)*u.st.x*step(p.z,.1);l+=wedge*.75;
  if(d.x>1.5){out=vec4f(max(l,.62+F*.4),0.,0.,0.);}else if(d.x>.5){let b=clamp(.38+F*1.25,0.,1.);out=vec4f(max(b,l*.5),0.,0.,1.);}else{out=vec4f(l,0.,0.,0.);}}
 else{out=vec4f(sky(r),0.,0.,0.);}
 pic[g.y*W+g.x]=out;}

@compute @workgroup_size(8,8) fn choose(@builtin(global_invocation_id) g:vec3u){
 let C=u32(u.grid.x);let R=u32(u.grid.y);if(g.x>=C||g.y>=R){return;}let W=C*2u;var s:array<vec4f,6>;var sum=vec4f(0.);var mx=0.;
 for(var j=0u;j<3u;j++){for(var i=0u;i<2u;i++){let v=pic[(g.y*3u+j)*W+g.x*2u+i];s[j*2u+i]=v;sum+=v;mx=max(mx,v.x);}}sum/=6.;
 // it goes quiet behind the words
 let c=vec2f(g.xy);let q=max(max(u.quiet.xy-c,c-u.quiet.zw)*vec2f(1.,1.6),vec2f(0.));let hush=mix(u.st.w,1.,smoothstep(0.,26.,length(q)));
 let grain=(hash(c+floor(u.view.w*.9+hash(c.yx)*7.)*7.13)-.5)*.11;
 var a=vec3f(0.);var b=vec3f(0.);let k=1.35;let tone=hush*(1.+grain*4.);
 a=clamp(vec3f(s[0].x,s[1].x,s[2].x)*tone*k,vec3f(0.),vec3f(1.));b=clamp(vec3f(s[3].x,s[4].x,s[5].x)*tone*k,vec3f(0.),vec3f(1.));
 let m=max(max(max(a.x,a.y),a.z),max(max(b.x,b.y),b.z));if(m>.02){a=pow(a/m,vec3f(1.5))*m;b=pow(b/m,vec3f(1.5))*m;}
 var best=0.;var bd=1e9;let n=i32(u.st.z);for(var i=0;i<n;i++){let x=sig[i*2].xyz-a;let y=sig[i*2+1].xyz-b;let d=dot(x,x)+dot(y,y)+hash(vec2f(f32(i)*1.7+c.x*3.1,c.y*7.7+floor(u.view.w*.7+hash(c)*9.)))*.2*min(m*1.6,1.)*(.4+.6*step(.12,m));if(d<bd){bd=d;best=f32(i);}}
 if(m<.055){best=0.;}
 var kind=0.;if(sum.y>.5){kind=1.;}else if(sum.z>.5){kind=2.;}else if(sum.w>.5){kind=select(3.,4.,sum.x>.7);}
 cell[g.y*C+g.x]=vec4f(best,clamp(m*1.05+.12,0.,1.),kind,hush);}
