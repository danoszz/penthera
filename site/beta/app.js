/* /beta: a sea of characters on WebGPU, its sound, and the sign-up form. SEA and DRAW are the two shaders; site/build.mjs puts them in front. */
const $=s=>document.querySelector(s),Q=new URLSearchParams(location.search),calmly=matchMedia('(prefers-reduced-motion:reduce)').matches;
const room=$('.room'),form=$('#join'),done=$('.done'),err=$('#err'),mail=$('#e'),cv=$('canvas');

/* ---------- the sea ---------- */
const tall=()=>matchMedia('(max-width:899px),(max-aspect-ratio:11/10)').matches;
const Sea=(()=>{
 const GL=' .,:;\'"`-_~=+*^/\\|()<>[]{}!?ilrvxczsnouYXJCLUQOZ0123456789%#$&@AI';let dev,ctx,ub,cells,pipes,bind,bind2,atlas,cols=0,rows=0,cw=7,ch=11,view=[.7,.6,1],quiet=[0,0,0,0],hits=[],fmt;
 let t=40,last=0,open=0,calm=0,goal=0,busy=false,run=true,raf=0,ready=false;
 const D=()=>Math.min(3,devicePixelRatio||1),U=new Float32Array(32);
 async function start(){
  if(!navigator.gpu||Q.has('still'))return;const ad=await navigator.gpu.requestAdapter();if(!ad)return;dev=await ad.requestDevice();dev.lost.then(()=>{ready=false;cv.classList.remove('on')});
  await document.fonts.load('22px Dep');ctx=cv.getContext('webgpu');fmt=navigator.gpu.getPreferredCanvasFormat();ctx.configure({device:dev,format:fmt,alphaMode:'opaque'});
  const m=dev.createShaderModule({code:SEA}),d=dev.createShaderModule({code:DRAW});
  const B=GPUBufferUsage,S=GPUShaderStage;ub=dev.createBuffer({size:128,usage:B.UNIFORM|B.COPY_DST});
  const lay=dev.createBindGroupLayout({entries:[{binding:0,visibility:S.COMPUTE,buffer:{type:'uniform'}},...[1,2,3,4].map(binding=>({binding,visibility:S.COMPUTE,buffer:{type:'storage'}})),{binding:5,visibility:S.COMPUTE,buffer:{type:'read-only-storage'}}]});
  const layout=dev.createPipelineLayout({bindGroupLayouts:[lay]});pipes={lay};
  for(const e of['ripple','settle','paint','choose'])pipes[e]=await dev.createComputePipelineAsync({layout,compute:{module:m,entryPoint:e}});
  pipes.draw=await dev.createRenderPipelineAsync({layout:'auto',vertex:{module:d,entryPoint:'vs'},fragment:{module:d,entryPoint:'fs',targets:[{format:fmt}]},primitive:{topology:'triangle-list'}});
  pipes.wa=dev.createBuffer({size:192*192*8,usage:B.STORAGE});pipes.wb=dev.createBuffer({size:192*192*8,usage:B.STORAGE});
  ready=true;size();if(Q.has('sent')){open=calm=goal=1}for(let i=0;i<(calmly?1:3);i++)frame(1/30);await dev.queue.onSubmittedWorkDone();cv.classList.add('on');document.documentElement.dataset.sea='on';if(!calmly&&!Q.has('hold'))loop(0)}
 function size(){if(!ready)return;const b=room.getBoundingClientRect(),d=D(),small=b.width<760;let w=small?5:6,h=small?8:9.5;const k=Math.max(1,Math.sqrt(b.width*b.height/(w*h)/30000));w=Math.round(w*k*d);h=Math.round(h*k*d);
  cv.width=Math.round(b.width*d);cv.height=Math.round(b.height*d);cw=w;ch=h;cols=Math.ceil(cv.width/w);rows=Math.ceil(cv.height/h);
  // every character, and how much ink it has in each of its six corners
  const n=GL.length,c=new OffscreenCanvas(w*n,h),x=c.getContext('2d',{willReadFrequently:true});x.fillStyle='#fff';x.textBaseline='middle';x.textAlign='center';x.font=`${Math.round(h*1.02)}px Dep`;[...GL].forEach((g,i)=>x.fillText(g,(i+.5)*w,h*.54));
  const px=x.getImageData(0,0,w*n,h).data,sig=new Float32Array(n*8);let top=0;for(let i=0;i<n;i++)for(let r=0;r<3;r++)for(let s=0;s<2;s++){let a=0,q=0;for(let y=r*h/3|0;y<((r+1)*h/3|0);y++)for(let z=s*w/2|0;z<((s+1)*w/2|0);z++){a+=px[(y*w*n+i*w+z)*4+3];q++}const o=r*2+s;sig[i*8+(o<3?o:o+1)]=a/q/255;top=Math.max(top,a/q/255)}
  for(let i=0;i<sig.length;i++)sig[i]/=top;
  atlas?.destroy();atlas=dev.createTexture({size:[w*n,h],format:'rgba8unorm',usage:GPUTextureUsage.TEXTURE_BINDING|GPUTextureUsage.COPY_DST|GPUTextureUsage.RENDER_ATTACHMENT});dev.queue.copyExternalImageToTexture({source:c},{texture:atlas},[w*n,h]);
  const B=GPUBufferUsage;for(const k of['sig','pic'])pipes[k]?.destroy();cells?.destroy();pipes.sig=dev.createBuffer({size:sig.byteLength,usage:B.STORAGE|B.COPY_DST});dev.queue.writeBuffer(pipes.sig,0,sig);pipes.pic=dev.createBuffer({size:cols*rows*96,usage:B.STORAGE});cells=dev.createBuffer({size:cols*rows*16,usage:B.STORAGE});
  bind=dev.createBindGroup({layout:pipes.lay,entries:[ub,pipes.wa,pipes.wb,pipes.pic,cells,pipes.sig].map((buffer,binding)=>({binding,resource:{buffer}}))});
  bind2=dev.createBindGroup({layout:pipes.draw.getBindGroupLayout(0),entries:[{binding:0,resource:{buffer:ub}},{binding:1,resource:{buffer:cells}},{binding:2,resource:atlas.createView()}]});place()}
 function place(){const b=room.getBoundingClientRect(),r=$('main').getBoundingClientRect(),d=D(),small=tall(),say=$('.say:not([hidden] *)').getBoundingClientRect(),foot=(r.bottom-b.top)/b.height;
  if(small){const z=Math.max(.2,Math.min(.8,(1-foot-.05)*.84/.545));view=[.5,foot+.05+.232*z,z]}else view=[Math.min(.78,Math.max(.7,(r.right-b.left+170)/b.width)),.5,1.02];
  quiet=[(r.left-b.left)*d/cw,(r.top-b.top)*d/ch,(r.right-b.left)*d/cw-(small?0:4),(say.bottom-b.top)*d/ch];if(ready&&(!run||calmly))frame(0)}
 function frame(dt){if(!ready)return;t+=dt;const e=calmly?1:1-Math.exp(-dt*1.5);open+=(goal-open)*(calmly?1:1-Math.exp(-dt*1.25));calm+=(goal-calm)*e;
  U.set([cols,rows,cw,ch,view[0],view[1],view[2],t,...quiet,open,calm,GL.length,.1]);for(let i=0;i<4;i++)U.set(hits[i]||[0,0,0,1],16+i*4);hits=hits.slice(4);dev.queue.writeBuffer(ub,0,U);
  const en=dev.createCommandEncoder(),p=en.beginComputePass();p.setBindGroup(0,bind);const go=(n,x,y)=>{p.setPipeline(pipes[n]);p.dispatchWorkgroups(Math.ceil(x/8),Math.ceil(y/8))};if(dt)for(let i=0;i<1;i++){go('ripple',192,192);go('settle',192,192)}go('paint',cols*2,rows*3);go('choose',cols,rows);p.end();
  const q=en.beginRenderPass({colorAttachments:[{view:ctx.getCurrentTexture().createView(),loadOp:'clear',clearValue:[1,1,1,1],storeOp:'store'}]});q.setPipeline(pipes.draw);q.setBindGroup(0,bind2);q.draw(3);q.end();dev.queue.submit([en.finish()])}
 function loop(now){if(!run||!ready)return;raf=requestAnimationFrame(loop);if(busy||now-last<31)return;const dt=Math.min(.05,(now-last)/1000);last=now;busy=true;frame(dt);dev.queue.onSubmittedWorkDone().then(()=>busy=false,()=>busy=false)}
 /* where the pointer touches the water */
 function touch(x,y,f){const b=room.getBoundingClientRect(),qx=(x-b.left-b.width*view[0])/b.height,qy=(y-b.top-b.height*view[1])/b.height;if(qy<.012)return;const k=2.7/qy;hits.push([qx*k,k*1.25*view[2]-11,f,5]);if(hits.length>8)hits.shift()}
 return{start,size,touch,drop:f=>hits.push([0,-.6,f,3]),open:()=>{goal=1;hits.push([0,-.8,-.35,1.2]);if(calmly||!run)frame(0)},pause:v=>{run=!v;cancelAnimationFrame(raf);if(run&&ready){last=performance.now();loop(last+40)}},get on(){return ready}}
})();

/* ---------- the sound: water, a low note, a small tone for every letter, and soft techno under the pointer. All made here, no recordings ---------- */
const Sound=(()=>{let c,out,ui,wet,echo,water=[],on=false,n=0,next=0,step=0;const BEAT=60/126,S16=BEAT/4;const SC=[293.66,329.63,392,440,493.88,587.33,659.25,783.99];
 function make(){c=new(window.AudioContext||webkitAudioContext)();out=c.createGain();out.gain.value=0;const lim=c.createDynamicsCompressor();lim.threshold.value=-16;ui=c.createGain();ui.gain.value=0;out.connect(lim);ui.connect(lim);lim.connect(c.destination);
  // an echo of three sixteenths, darker every time it comes back
  echo=c.createGain();const dl=c.createDelay(1),fb=c.createGain(),dk=c.createBiquadFilter(),side=c.createStereoPanner();dl.delayTime.value=S16*3;fb.gain.value=.42;dk.type='lowpass';dk.frequency.value=1500;side.pan.value=.35;echo.connect(dl);dl.connect(dk);dk.connect(fb);fb.connect(dl);dk.connect(side);side.connect(ui);
  const sr=c.sampleRate,ir=c.createBuffer(2,sr*3.2,sr);for(let h=0;h<2;h++){const d=ir.getChannelData(h);let l=0;for(let i=0;i<d.length;i++){const s=i/sr;l+=(.5*Math.exp(-s)+.04)*((Math.random()*2-1)-l);d[i]=l*Math.exp(-s/.75)*Math.min(1,s*90)}}const v=c.createConvolver();v.buffer=ir;wet=c.createGain();wet.gain.value=.7;wet.connect(v);v.connect(out);
  const nb=c.createBuffer(1,sr*7,sr),d=nb.getChannelData(0);let b=0;for(let i=0;i<d.length;i++){b=(b+.03*(Math.random()*2-1))/1.03;d[i]=b*3.2}for(let i=0;i<sr*.5;i++){const k=i/(sr*.5);d[i]=d[i]*Math.sqrt(k)+d[d.length-(sr*.5|0)+i]*Math.sqrt(1-k)}
  for(const[pan,rate,per,f]of[[-.6,.83,9.1,520],[.6,.71,12.7,640],[0,.4,17.3,260]]){const s=c.createBufferSource(),lp=c.createBiquadFilter(),g=c.createGain(),p=c.createStereoPanner(),o=c.createOscillator(),og=c.createGain(),of=c.createGain();s.buffer=nb;s.loop=true;s.loopEnd=6.5;s.playbackRate.value=rate;lp.type='lowpass';lp.frequency.value=f;g.gain.value=.2;o.frequency.value=1/per;og.gain.value=.12;of.gain.value=f*.45;o.connect(og);og.connect(g.gain);o.connect(of);of.connect(lp.frequency);p.pan.value=pan;s.connect(lp);lp.connect(g);g.connect(p);p.connect(out);s.start(0,Math.random()*5);o.start();water.push(g,lp)}
  for(const[f,a]of[[73.42,.05],[73.7,.04],[110,.022],[146.9,.012]]){const o=c.createOscillator(),g=c.createGain();o.frequency.value=f;g.gain.value=a;o.connect(g);g.connect(out);g.connect(wet);o.start()}}
 const tine=(f,v,d,at=0)=>{const s=c.currentTime+at;for(const[m,a,k]of[[1,1,1],[1.003,.4,.9],[2,.18,.45],[5.4,.03,.08]]){const o=c.createOscillator(),g=c.createGain();o.frequency.value=f*m;g.gain.setValueAtTime(0,s);g.gain.linearRampToValueAtTime(v*a,s+.006);g.gain.setTargetAtTime(0,s+.006,d*k/4);o.connect(g);g.connect(out);g.connect(wet);o.start(s);o.stop(s+d*k*2+.1)}};
 /* two saws through a filter that closes at once: the short note of techno, played softly */
 const pluck=(f,v,cut,d,at=0,send=.5)=>{const s=c.currentTime+at,lp=c.createBiquadFilter(),g=c.createGain(),e=c.createGain();lp.type='lowpass';lp.Q.value=5;lp.frequency.setValueAtTime(cut,s);lp.frequency.exponentialRampToValueAtTime(Math.max(90,f*.9),s+d);g.gain.setValueAtTime(0,s);g.gain.linearRampToValueAtTime(v,s+.004);g.gain.setTargetAtTime(0,s+.004,d/3.5);e.gain.value=send;lp.connect(g);g.connect(ui);g.connect(e);e.connect(echo);
  for(const m of[.996,1.004]){const o=c.createOscillator();o.type='sawtooth';o.frequency.value=f*m;o.connect(lp);o.start(s);o.stop(s+d*2)}};
 const kick=v=>{const s=c.currentTime,o=c.createOscillator(),g=c.createGain();o.frequency.setValueAtTime(150,s);o.frequency.exponentialRampToValueAtTime(46,s+.07);g.gain.setValueAtTime(0,s);g.gain.linearRampToValueAtTime(v,s+.003);g.gain.setTargetAtTime(0,s+.03,.05);o.connect(g);g.connect(ui);o.start(s);o.stop(s+.4)};
 const level=()=>{for(const[g,v,up]of[[out,.27,.7],[ui,.5,.02]]){g.gain.cancelScheduledValues(c.currentTime);g.gain.setTargetAtTime(on?v:0,c.currentTime,on?up:.05)}};
 return{get on(){return on},off(){on=false;if(c)level()},
  /* a browser gives no sound before the first click, tap or key: then resume() waits, and we ask again at the next one */
  async start(){try{if(!c)make();await c.resume()}catch{/* no sound here */return false}if(c.state!=='running')return false;if(!on){on=true;level()}return true},
  hover(i){if(on)pluck(SC[[0,3,1,4,2][i%5]],.075,1700,.15)},
  press(strong){if(!on)return;kick(strong?.17:.12);if(strong)[146.83,220,329.63].forEach((f,i)=>pluck(f,.04,1900,.2,i*.004,.6))},
  /* moving over the picture plays a line of sixteenths: left is low, right is high, further down is darker */
  move(x,y){if(!on)return;const t=c.currentTime;if(t<next)return;const k=Math.ceil((t+.005)/S16);next=k*S16;if(k%8!==0&&k%8!==3&&k%8!==6)return;step++;const f=SC[Math.min(7,Math.max(0,(x*6|0)+[0,1,0,2][step%4]))]/2;pluck(f,.05,600+1500*(1-y),.13,k*S16-t,.4)},
  key(){if(on)tine(SC[[0,2,4,3,5,2,6,4,1,3,7,5][n++%12]],.045,1.1)},
  open(){if(!on)return;const s=c.currentTime;for(let i=0;i<water.length;i++)i%2?0:water[i].gain.setTargetAtTime(.05,s,1.4);[[73.42,.2,5,0],[146.83,.09,4,.05],[220,.06,4,.22],[293.66,.05,4,.44],[369.99,.04,4.5,.7],[587.33,.025,5,1.05]].forEach(x=>tine(...x))},hide(h){if(c&&on)h?c.suspend():c.resume()}}
})();

/* ---------- the form ---------- */
const say=(b,on,a,z)=>{b.setAttribute('aria-pressed',on);b.querySelector('b').textContent=on?a:z};
const snd=$('#snd');let chosen=false;const heard=()=>say(snd,Sound.on,'on','off');
snd.onclick=()=>{chosen=true;if(Sound.on){Sound.off();heard()}else Sound.start().then(ok=>{heard();if(ok)Sound.press(true)})};
/* sound is on by itself: at once where the browser allows it, otherwise from the first click, tap or typed key. Turned off by hand, it stays off */
const wake=()=>chosen||Sound.on||document.hidden?Promise.resolve(false):Sound.start().then(ok=>{heard();return ok});
let still=false;$('#mov').onclick=e=>{still=!still;Sea.pause(still);e.currentTarget.textContent=still?'Play':'Pause'};
function sent(quietly){form.hidden=true;done.hidden=false;if(!quietly){Sea.open();Sound.open();done.focus({preventScroll:true})}}
const tell=(text,invalid,address)=>{err.textContent=text;if(address){const a=document.createElement('a');a.href='mailto:daan@penthera.org?subject=Safety%20Sanctuary%20beta';a.textContent='daan@penthera.org';err.append(' ',a)}err.hidden=!text;mail.setAttribute('aria-invalid',!!invalid)};
const BAD='That doesn’t look like an email address yet',DOWN='The list doesn’t answer right now, so nothing was saved. Try again later, or write to',go=form.querySelector('.row button');
const post=async body=>{try{return(await fetch('/api/beta',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(12000)})).status}catch{return 0/* no answer: the page says so */}};
form.addEventListener('submit',async e=>{e.preventDefault();if(go.disabled)return;if(!fine()){tell(BAD,true);mail.focus();return}tell('');go.disabled=true;
 const status=await post({email:mail.value.trim()});
 go.disabled=false;if(status===200)return sent();if(status===400){tell(BAD,true);mail.focus()}else if(status===429)tell('That was a lot of tries. Wait a minute, and press it again');else tell(DOWN,false,true)});
const fine=()=>/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(mail.value.trim());
const claim=$('#claim'),user=$('#u'),uerr=$('#uerr'),held=$('#held'),take=claim.querySelector('button'),NAME=/^@?[a-z][a-z0-9_]{2,19}$/i;
const note=(text,bad)=>{uerr.textContent=text;uerr.hidden=!text;user.setAttribute('aria-invalid',!!bad)};
claim.addEventListener('submit',async e=>{e.preventDefault();if(take.disabled)return;const name=user.value.trim().replace(/^@/,'').toLowerCase();
 if(!NAME.test(name)){note('Use 3 to 20 letters, digits or _, and start with a letter',true);user.focus();return}note('');take.disabled=true;
 const status=await post({email:mail.value.trim(),username:name});take.disabled=false;
 if(status===200){claim.hidden=true;held.textContent='We’re holding @'+name+' for you';held.hidden=false;Sea.drop(1);Sound.open();held.focus({preventScroll:true})}
 else if(status===409){note('@'+name+' is taken. Try another one',true);user.focus()}else if(status===429)note('That was a lot of tries. Wait a minute, and press it again');else note('Your place is saved, but the name isn’t yet. Try it again later')});
user.addEventListener('input',()=>{if(!uerr.hidden)note('');Sound.key();Sea.drop(.05)});
mail.addEventListener('input',()=>{if(!err.hidden&&fine())tell('');Sound.key();Sea.drop(.05)});
let lx=0,ly=0;addEventListener('pointermove',e=>{document.querySelectorAll('.plate').forEach(p=>{const r=p.getBoundingClientRect();p.style.setProperty('--lx',e.clientX-r.left+'px');p.style.setProperty('--ly',e.clientY-r.top+'px')});const d=Math.hypot(e.clientX-lx,e.clientY-ly);if(d<9)return;lx=e.clientX;ly=e.clientY;Sea.touch(lx,ly,Math.min(.05,d*.0012))});
const part=e=>e.target.closest?.('button,a,input,summary');let over=null;const parts=[...document.querySelectorAll('button,a,input,summary')];
addEventListener('pointerover',e=>{if(e.pointerType==='touch')return;const p=part(e);if(p&&p!==over)Sound.hover(parts.indexOf(p));over=p});
addEventListener('pointermove',e=>{if(e.pointerType!=='touch'&&!part(e))Sound.move(e.clientX/innerWidth,e.clientY/innerHeight)});
addEventListener('pointerdown',e=>{Sea.touch(e.clientX,e.clientY,-.16);const p=part(e);if(p===snd)return;if(Sound.on)Sound.press(!!p);else wake().then(ok=>ok&&Sound.press(!!p))});
addEventListener('pointerup',e=>{if(part(e)!==snd)wake()});
addEventListener('keydown',e=>{if(e.key.length===1&&!e.metaKey&&!e.ctrlKey&&!e.altKey&&part(e)!==snd)wake()});
let rt;addEventListener('resize',()=>{clearTimeout(rt);rt=setTimeout(Sea.size,140)});
document.addEventListener('visibilitychange',()=>{Sound.hide(document.hidden);wake();if(!still)Sea.pause(document.hidden)});
if(Q.has('sent'))sent(true);if(Q.has('bare'))document.body.classList.add('bare');
const bad=e=>{console.warn('No live sea here, the still picture stays:',e);$('#mov').hidden=true};
wake();
Sea.start().then(()=>{$('#mov').hidden=!Sea.on||calmly},bad);
