struct U{grid:vec4f,view:vec4f,quiet:vec4f,st:vec4f,hit:array<vec4f,4>}
@group(0) @binding(0) var<uniform> u:U;
@group(0) @binding(1) var<storage,read> cell:array<vec4f>;
@group(0) @binding(2) var atlas:texture_2d<f32>;
@vertex fn vs(@builtin(vertex_index) i:u32)->@builtin(position) vec4f{return vec4f(f32(i32(i&1u)*4-1),f32(i32(i>>1u)*4-1),0.,1.);}
@fragment fn fs(@builtin(position) p:vec4f)->@location(0) vec4f{
 let c=vec2u(p.xy/u.grid.zw);if(c.x>=u32(u.grid.x)||c.y>=u32(u.grid.y)){return vec4f(1.);}
 let v=cell[c.y*u32(u.grid.x)+c.x];let in=vec2i(p.xy-vec2f(c)*u.grid.zw);let g=textureLoad(atlas,vec2i(i32(v.x)*i32(u.grid.z)+in.x,in.y),0).a;
 let blue=vec3f(0.,0.,.929);let paper=vec3f(1.);let ink=vec3f(.043,.043,.063);var col=mix(paper,ink,g*v.y);
 if(v.z>3.5){col=mix(paper,mix(blue,paper,g*.5),v.w);}else if(v.z>2.5){col=mix(paper,blue,g*v.w);}else if(v.z>1.5){col=paper;}else if(v.z>.5){col=blue;}
 return vec4f(col,1.);}
