import {hash} from 'node:crypto';
import canonicalize from 'canonicalize';

// 命令账本中的规范 JSON 以原文和 SHA-256 同时匹配。每次从当前行解析独立对象，
// 只复用规范化和摘要校验；引用关系、帧内容、终态、占用和当前资格仍由调用者逐次核对。
const verified=new Map(),byteLimit=4*1024*1024;
let occupied=0;
export function readVerifiedJson(text,expected,need,code='integrity'){
 const value=JSON.parse(text);
 if(typeof text==='string'&&verified.get(expected)===text)return value;
 const valid=typeof text==='string'&&canonicalize(value)===text&&'sha256:'+hash('sha256',text,'hex')===expected;
 if(!valid){need(false,code);throw new Error(code);}
 const size=2*(text.length+expected.length);
 if(size<=byteLimit&&!verified.has(expected)){
  while(verified.size>=512||occupied+size>byteLimit){
   const oldest=verified.keys().next().value;
   occupied-=2*(oldest.length+verified.get(oldest).length);
   verified.delete(oldest);
  }
  verified.set(expected,text);occupied+=size;
 }
 return value;
}

// 仅用于纯JSON原件校验器。数据库关系、当前资格、撤销和时钟不得进入此缓存。
// 键包含完整原文及全部验证参数；调用者可选择深层冻结的只读原件。
function freeze(value){
 if(value!==null&&typeof value==='object'){
  for(const child of Object.values(value))freeze(child);
  Object.freeze(value);
 }
 return value;
}

export function cacheVerifiedDocument(validate,{maxBytes=1048576,maxEntries=64,immutable=false}={}){
 const entries=new Map();let bytes=0;
 const read=immutable?(...input)=>freeze(validate(...input)):validate;
 return (text,...parameters)=>{
  // JSON数组会把undefined、NaN等折叠为null；非字符串参数直接校验，不能共享键。
  if(typeof text!=='string'||parameters.some(value=>typeof value!=='string')||text.length*2>maxBytes)return read(text,...parameters);
  // 序列化后的字符串数组不含实际换行，不必再次转义可能很长的原文。
  const key=JSON.stringify(parameters)+'\n'+text;
  if(entries.has(key)){
   const saved=entries.get(key);entries.delete(key);entries.set(key,saved);
   return immutable?saved.value:structuredClone(saved.value);
  }
  const value=read(text,...parameters);
  if(value===null||value===undefined)return value;
  const size=2*(key.length+JSON.stringify(value).length);
  if(size>maxBytes||maxEntries<1)return value;
  const copy=immutable?value:structuredClone(value);
  while(entries.size>=maxEntries||bytes+size>maxBytes){
   const oldest=entries.keys().next().value;bytes-=entries.get(oldest).size;entries.delete(oldest);
  }
  entries.set(key,{value:copy,size});bytes+=size;return value;
 };
}
