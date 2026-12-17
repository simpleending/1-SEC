import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import test from 'node:test';
import {openProtectedReader} from './protected-reader.mjs';

const denied = {message:'Protected reader channel unavailable'};
const ask = {requestId:'a'.repeat(64),permission:3,phase:'read'};
const nextTurn = () => new Promise(resolve => setImmediate(resolve));

function fixture({inputFailure,outputFailure,writeFailure=false} = {}) {
  const calls=[];
  const input = Object.assign(new EventEmitter(), {destroyed:false});
  const output = Object.assign(new EventEmitter(), {destroyed:false,writableEnded:false});
  function attempt(leg, failure, onClose, stream) {
    calls.push(leg);
    if (failure==='throw') throw Error('fixture-only private close reason');
    if (failure==='reject') return Promise.reject(Error('fixture-only private close reason'));
    onClose();
    stream.emit('close'); // Reenters close while the other side remains open.
    return stream;
  }
  input.destroy=()=>attempt('input',inputFailure,()=>{input.destroyed=true},input);
  output.end=()=>attempt('output',outputFailure,()=>{output.writableEnded=true},output);
  output.write=(_frame,callback)=>{if(writeFailure)callback(Error('fixture-only private wire reason'));return true};
  return {input,output,calls,reader:openProtectedReader(input,output)};
}

test('explicit close independently ends output after input destroy throws',async()=>{
  const {reader,calls,input,output}=fixture({inputFailure:'throw'});
  const outstanding=assert.rejects(reader.authorize(ask),denied);
  assert.doesNotThrow(()=>reader.close());
  await outstanding;
  assert.equal(reader.signal.aborted,true);
  assert.equal(input.destroyed,false); // Failure is not OS closure.
  assert.equal(output.writableEnded,true);
  assert.deepEqual(calls,['input','output']);
  await assert.rejects(reader.readStatus(),denied);
  reader.close();
  assert.deepEqual(calls,['input','output']);
});

test('abort-driven close contains output-end throw without reviving the reader',async()=>{
  const {reader,calls,input,output}=fixture({outputFailure:'throw'});
  const caller=new AbortController();
  const outstanding=assert.rejects(reader.authorize(ask,caller.signal),denied);
  caller.abort();
  await outstanding;
  await nextTurn(); // An uncaught AbortSignal listener exception would fail the test.
  assert.equal(reader.signal.aborted,true);
  assert.equal(input.destroyed,true);
  assert.equal(output.writableEnded,false);
  assert.deepEqual(calls,['input','output']);
  await assert.rejects(reader.authorize({...ask,requestId:'b'.repeat(64)}),denied);
  reader.close();
  assert.deepEqual(calls,['input','output']);
});

test('request timeout attempts both sides and contains close promise rejections',{timeout:3500},async()=>{
  const {reader,calls}=fixture({inputFailure:'reject',outputFailure:'reject'});
  await assert.rejects(reader.authorize(ask),denied);
  await nextTurn(); // Neither independently rejected close can be unhandled.
  assert.equal(reader.signal.aborted,true);
  assert.deepEqual(calls,['input','output']);
  reader.close();
  assert.deepEqual(calls,['input','output']);
});

test('malformed transport reply and failed write still attempt both owned halves',async()=>{
  {
    const {reader,calls,input}=fixture({inputFailure:'throw'});
    const outstanding=assert.rejects(reader.authorize(ask),denied);
    assert.doesNotThrow(()=>input.emit('data',Buffer.from('not-json\n')));
    await outstanding;
    assert.deepEqual(calls,['input','output']);
  }
  {
    const {reader,calls}=fixture({inputFailure:'throw',writeFailure:true});
    await assert.rejects(reader.authorize(ask),denied);
    assert.deepEqual(calls,['input','output']);
  }
});

test('already-closed stream flags avoid a duplicate native close of that half',()=>{
  const first=fixture();
  first.input.destroyed=true;
  first.reader.close();
  assert.deepEqual(first.calls,['output']);

  const second=fixture();
  second.output.writableEnded=true;
  second.reader.close();
  assert.deepEqual(second.calls,['input']);
});
