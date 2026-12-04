// Fixed, harmless examples. Never execute user-supplied strings here.
const entries=[];
let commentPending=false;
function outcome(state,title,detail){
 document.getElementById('scenario-result').className='scenario-result '+state;
 document.getElementById('result-title').textContent=title;
 document.getElementById('result-detail').textContent=detail;
}
function log(text){entries.push(text);document.getElementById('events').textContent=entries.join('\n');}
document.addEventListener('securitypolicyviolation',event=>{
 log('БЛОКИРОВКА: '+event.effectiveDirective+' → '+event.blockedURI);
 if(commentPending&&event.effectiveDirective==='script-src-attr'){
  commentPending=false;
  outcome('protected','ЗАЩИТА СРАБОТАЛА: сообщение не изменилось','Сайт вставил опасный комментарий, но строгая CSP запретила выполнение кода внутри него. Зелёное сообщение осталось прежним. Ошибку вывода HTML всё равно нужно исправить.');
 }
});
document.addEventListener('DOMContentLoaded',()=>{
 // A fixed preset demonstrates an unsafe HTML sink without accepting arbitrary code.
 const comment='<p>Полезный комментарий!</p><img alt="Тестовый вложенный файл" src="data:image/png;base64,broken" onerror="document.getElementById(\'demo-notice\').textContent=\'СТРАНИЦА ПОДМЕНЕНА: код из комментария выполнился\';document.getElementById(\'demo-notice\').classList.add(\'compromised\');document.getElementById(\'comment-result\').textContent=\'XSS сработала: обработчик картинки изменил другую часть страницы.\'">';
 document.getElementById('comment-code').textContent=comment;
 new MutationObserver(()=>{
  if(commentPending&&document.getElementById('demo-notice').classList.contains('compromised')){
   commentPending=false;
   outcome('attacked','КОД ИЗ КОММЕНТАРИЯ ИЗМЕНИЛ СТРАНИЦУ','Сообщение стало красным. Сайт принял комментарий за HTML, а слабая CSP разрешила спрятанный обработчик. Теперь нажмите кнопку 2, чтобы увидеть безопасный вывод.');
  }
 }).observe(document.getElementById('demo-notice'),{attributes:true,childList:true});
 function resetComment(){
  const notice=document.getElementById('demo-notice');
  notice.textContent='Официальное сообщение демо: страница работает нормально.';
  notice.classList.remove('compromised');
  document.getElementById('comment-output').replaceChildren();
 }
 document.getElementById('attack-comment').addEventListener('click',()=>{
  resetComment();
  commentPending=true;
  outcome('','Проверяем комментарий…','Ожидаем выполнения или блокировки обработчика браузером.');
  document.getElementById('comment-result').textContent='Комментарий вставлен как HTML. Результат зависит от CSP; посмотрите сообщение и журнал.';
  log('КОММЕНТАРИЙ: фиксированный HTML вставлен через innerHTML.');
  document.getElementById('comment-output').innerHTML=comment;
 });
 document.getElementById('safe-comment').addEventListener('click',()=>{
  commentPending=false;
  resetComment();
  outcome('protected','БЕЗОПАСНЫЙ ВЫВОД: код стал обычным текстом','Это тот же комментарий, но сайт использовал textContent вместо innerHTML. Браузер не создаёт обработчик из текста, поэтому сообщение остаётся зелёным даже при слабой CSP.');
  document.getElementById('comment-output').textContent=comment;
  document.getElementById('comment-result').textContent='Безопасный вывод: textContent показывает разметку как текст. Код не запускается даже при слабой CSP.';
  log('КОММЕНТАРИЙ: безопасный вывод через textContent.');
 });
 document.getElementById('policy').textContent=document.querySelector('meta[http-equiv="Content-Security-Policy"]').content;
 document.getElementById('run').addEventListener('click',()=>{
  document.getElementById('run').disabled=true;
  log('Запущены фиксированные примеры. Нажмите также тестовую кнопку.');
  const script=document.createElement('script');
  script.textContent="document.getElementById('inline-result').textContent='ВНЕДРЁННЫЙ SCRIPT ВЫПОЛНЕН: текст изменён';";
  document.body.append(script);
  const button=document.getElementById('injected-button');
  button.disabled=false;
  button.setAttribute('onclick',"document.getElementById('handler-result').textContent='ВНЕДРЁННЫЙ ONCLICK ВЫПОЛНЕН: подпись изменена';");
  button.addEventListener('click',()=>log('Клик получен разрешённым внешним скриптом. Результат inline-onclick смотрите выше.'));
  try{
   eval("document.getElementById('eval-result').textContent='EVAL ВЫПОЛНЕН: строка стала программой';");
   log('РАЗРЕШЕНО: eval.');
  }catch(error){log('Выполнение eval отклонено: '+error.name);}
  const image=new Image();
  image.alt='Учебная картинка data:';
  image.onload=()=>log('РАЗРЕШЕНО: картинка data:.');
  image.onerror=()=>log('Картинка data: не загружена; событие CSP указывает причину.');
  image.src='data:image/svg+xml,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="180" height="44"><rect width="180" height="44" fill="teal"/><text x="14" y="28" fill="white">DATA IMAGE</text></svg>');
  document.getElementById('image-result').append(image);
 });
});
