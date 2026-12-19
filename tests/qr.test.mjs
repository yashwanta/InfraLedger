import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {encodeQr,qrPath} from '../web/src/qr.ts';

// Sample URI with a well-known example seed (not a real secret). This exact matrix was
// decoded with an independent reader (zxing-cpp) when the encoder was written.
const SAMPLE='otpauth://totp/InfraLedger:it.admin%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=InfraLedger';
const hash=m=>createHash('sha256').update(m.map(r=>r.map(v=>v?1:0).join('')).join('\n')).digest('hex');

function formatInfo(m){
 // First copy of the 15 format bits, around the top-left finder pattern.
 const cells=[[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
 const bits=cells.reduce((acc,[x,y],i)=>acc|((m[y][x]?1:0)<<i),0)^0x5412;
 return {level:bits>>>13,mask:(bits>>>10)&7};
}

test('sample otpauth URI encodes to the independently verified matrix',()=>{
 const m=encodeQr(SAMPLE);
 assert.equal(m.length,45); // version 7
 assert.equal(hash(m),'5c3b756b463b3d0ec3ad35f32ae1c03d50b9e917b01c50c6867084be430cc712');
});

test('finder patterns, timing and dark module are in place',()=>{
 for(const text of ['A','x'.repeat(150)]){
  const m=encodeQr(text),n=m.length;
  for(const [cx,cy] of [[3,3],[n-4,3],[3,n-4]]){
   for(let d=-3;d<=3;d++){
    assert.equal(m[cy-3][cx+d],true);assert.equal(m[cy+3][cx+d],true);
    assert.equal(m[cy+d][cx-3],true);assert.equal(m[cy+d][cx+3],true);
   }
   assert.equal(m[cy][cx],true);
  }
  for(let i=8;i<n-8;i++){assert.equal(m[6][i],i%2===0);assert.equal(m[i][6],i%2===0)}
  assert.equal(m[n-8][8],true);
 }
});

test('format information says error correction level M',()=>{
 for(const text of ['A',SAMPLE,'y'.repeat(200)]){
  const {level,mask}=formatInfo(encodeQr(text));
  assert.equal(level,0);assert.ok(mask>=0&&mask<8);
 }
});

test('size grows with the text and stops at version 10',()=>{
 assert.equal(encodeQr('z'.repeat(14)).length,21);
 assert.equal(encodeQr('z'.repeat(15)).length,25);
 assert.equal(encodeQr('z'.repeat(213)).length,57);
 assert.throws(()=>encodeQr('z'.repeat(214)),/too long/);
});

test('svg path covers every dark module inside the quiet zone',()=>{
 const m=encodeQr('HELLO'),{size,d}=qrPath(m);
 assert.equal(size,m.length+8);
 assert.equal((d.match(/M/g)||[]).length,m.flat().filter(Boolean).length);
 assert.match(d,/^(M\d+ \d+h1v1h-1z)+$/);
});
