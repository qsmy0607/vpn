const $ = id => document.getElementById(id);
const platforms = [
 ['windows','Windows','岚途客户端 · Windows 10 / 11 x64','#0065bd,#2293d7','M6 14L46 9V47H6ZM51 8L96 1V47H51ZM6 52H46V91L6 85ZM51 52H96V99L51 92Z'],
 ['android','Android','岚途 Beta · Android 11 及以上','#397f28,#86c342','M20 34Q22 18 32 13L25 2L28 1L36 11Q50 5 64 11L72 1L75 2L68 13Q78 18 80 34ZM34 21a3 3 0 1 0 6 0a3 3 0 1 0-6 0M60 21a3 3 0 1 0 6 0a3 3 0 1 0-6 0M20 38H80V76H69V97H57V76H43V97H31V76H20ZM5 38H16V70H5ZM84 38H95V70H84Z'],
 ['ios','iPhone 与 iPad','岚途客户端 · 暂未发布','#17181f,#424550','M30 3H70Q78 3 78 11V89Q78 97 70 97H30Q22 97 22 89V11Q22 3 30 3ZM28 10V90H72V10ZM42 14H58V17H42ZM39 83H61V86H39Z'],
 ['mac','Mac','岚途客户端 · 暂未发布','#56627a,#939fb3','M10 12H90V72H10ZM16 18V66H84V18ZM2 76H98L90 85H10Z'],
 ['linux','Linux','岚途客户端 · 暂未发布','#be5e05,#f6a826','M5 14H95V86H5ZM12 22V78H88V22ZM22 35L27 30L46 49L27 68L22 63L36 49ZM48 62H73V68H48Z']
];
for(const [id,name,desc,colors,path] of platforms){
 const card=document.createElement('a');
 card.href='#'+id;
 card.style.background='linear-gradient(125deg,'+colors+')';
 card.innerHTML='<svg aria-hidden="true" viewBox="0 0 100 100"><path fill-rule="evenodd" d="'+path+'"/></svg><b>'+name+'</b>'+desc+'<span>' +(id==='windows'||id==='android'?'下载与使用说明　→':'查看平台状态　→')+'</span>';
 $('cards').append(card);
}
const modal=$('modal'),form=$('signup'),msg=$('msg');
function show(){
 const id=location.hash.slice(1)||'downloads';
 const platform=platforms.find(p=>p[0]===id);
 document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+(platform?'downloads':id)));
 if(!platform && id!=='register'){modal.close();return}
 msg.textContent=''; msg.className=''; form.reset(); form.hidden=!!platform;
 $('heading').textContent=platform?platform[1]+' 使用指南':'注册岚途账号';
 $('guide').replaceChildren();
 if(platform){
 if(id==='android'){
 $('guide').innerHTML='<ol><li>在 Android 11 或更高版本的手机上下载并安装岚途 Beta。</li><li>在应用内注册，管理员启用后登录。已有账号可直接登录。</li><li>选择在线线路，点击连接，确认系统 VPN 授权。无需导入配置。</li></ol><a class="cta" href="./Lantu-Android.apk" download>下载 Android 版 · APK</a>';
}else{
 const win=id==='windows';

 $('guide').innerHTML=win?'<ol><li>下载 Windows 安装包，双击安装。运行环境和连接组件已包含在内。</li><li>从桌面打开岚途 VPN，点击「立即注册」，已有账号可直接登录。</li><li>管理员启用账号后登录，选择在线线路并点击连接。首次连接时请确认 Windows 授权。</li></ol><a class="cta" href="./Lantu-Windows-x64.msi">下载 Windows x64 安装包</a>':'<p>岚途暂未发布该平台的客户端。可使用 Windows 或 Android 版。</p><a href="#windows">查看 Windows 版</a>';
 }
 } if(!modal.open)modal.showModal();
}
$('close').onclick=()=>modal.close();
modal.onclose=()=>{form.reset();if(location.hash!=='#help')history.replaceState(null,'',location.pathname)};
window.addEventListener('hashchange',show);show();
form.onsubmit=async event=>{
 event.preventDefault();
 const {username,password,confirm}=Object.fromEntries(new FormData(form));
 if(password!==confirm){msg.textContent='两次输入的密码不一致。';return}
 const button=form.querySelector('button');
 button.disabled=true;msg.textContent='正在提交…';
 try{
 const response=await fetch('/api/client/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password}),redirect:'error'});
 const data=await response.json();
 if(!response.ok){msg.textContent=data.message||'注册失败，请稍后重试。';return}
 form.reset();form.hidden=true;msg.className='ok';msg.textContent='注册成功！管理员启用后，即可在客户端登录。';
 }catch{msg.textContent='暂时无法连接服务，请稍后重试。'}
 finally{button.disabled=false}
};
