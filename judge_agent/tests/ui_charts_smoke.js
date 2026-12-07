// Run with: node tests/ui_charts_smoke.js
// Checks actual SVG values without launching a browser or calling an API.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const path = require('path');

class Node {
  constructor(tag) {this.tag=tag;this.children=[];this.attrs={};this.textContent='';}
  setAttribute(name,value){this.attrs[name]=String(value)}
  appendChild(child){this.children.push(child);return child}
  replaceChildren(){this.children=[]}
  addEventListener(){}
}
const sandbox={window:{},document:{createElementNS:(_,tag)=>new Node(tag)}};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../app/platform/charts.js'),'utf8'),sandbox);
const charts=sandbox.window.AXCharts;
const builder=new Node('svg'),hacker=new Node('svg'),missing=new Node('svg');
assert(charts.line(builder,['Iteration 1','Iteration 2'],[{name:'Builder',color:'#123',values:[85,85]}]));
assert(charts.line(hacker,['Iteration 1','Iteration 2'],[{name:'Hacker controls',color:'#456',values:[6.43,20.36]}]));
assert.strictEqual(builder.children.filter(item=>item.tag==='circle').length,2);
assert.strictEqual(hacker.children.filter(item=>item.tag==='circle').length,2);
assert(builder.children.find(item=>item.tag==='polyline').attrs.points.split(' ')[0].endsWith('59.5'));
assert(hacker.children.find(item=>item.tag==='polyline').attrs.points.split(' ')[1].endsWith('195.244'));
assert(charts.line(missing,['Iteration 1','Iteration 2'],[{name:'Gaps',color:'#789',values:[null,50]}]));
assert.strictEqual(missing.children.filter(item=>item.tag==='circle').length,1);
assert.strictEqual(missing.children.filter(item=>item.tag==='polyline').length,0);
assert.strictEqual(charts.line(new Node('svg'),[],[]),false);
const bars=new Node('svg');assert(charts.bars(bars,[{label:'Prompt injection',value:3}]));
const donut=new Node('svg');assert(charts.donut(donut,[{label:'High',value:2,color:'#abc'}]));
console.log('SVG chart smoke test passed: exact scores, flat trend, rising trend, missing values, bars and donut.');
