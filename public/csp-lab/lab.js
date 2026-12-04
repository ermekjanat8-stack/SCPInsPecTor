const frame=document.getElementById('experiment');
frame.addEventListener('load',()=>{frame.classList.remove('is-loading');frame.setAttribute('aria-busy','false');});
for(const mode of ['weak','strict']) document.getElementById(mode).addEventListener('click',()=>{
 frame.classList.add('is-loading');
 frame.setAttribute('aria-busy','true');
 frame.src=mode+'.html';
 document.getElementById('mode').textContent=mode==='weak'?'Сейчас выбрана слабая политика.':'Сейчас выбрана строгая политика.';
 for(const key of ['weak','strict']) document.getElementById(key).setAttribute('aria-pressed',String(key===mode));
});
