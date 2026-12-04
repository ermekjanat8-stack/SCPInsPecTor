import {report} from '../analyzer.mjs';
import {infer} from '../ml-core.mjs';
import model from '../ml/model.json';

export function browserAudit({mode,policy,reportOnly}) {
 if(mode!=='text') throw Error('Проверка URL требует локального Node.js-сервера. Здесь доступен аудит текста CSP.');
 const result=report(reportOnly?[]:[policy],reportOnly?[policy]:[]);
 return {...result,mlInfo:{version:model.version,algorithm:'Логистическая регрессия · 23 признака',evaluation:model.evaluation},policies:result.policies.map(p=>{
  const ml=infer(model,p.raw);
  const ruleClass=p.findings.some(f=>f.level==='high')?'high':p.findings.some(f=>['medium','low'].includes(f.level))?'review':'lower';
  return {...p,ml:{...ml,ruleClass,disagrees:ml.status==='ok'&&ml.class!==ruleClass}};
 })};
}
