// Server-side client for one directly inherited anonymous parent pipe pair.
// Never import into browser code. Only the optional sanitized status view may carry data.
const VERSION = '1sec-protected-read-v1';
const CAP = 512;
const STATUS_CAP = 4096;
const STATUS_BODY_CAP = 3072;
const STATUS_PENDING_READS = 4;
const MAX_REQUESTS = 32;
const MAX_AGE = 500;
const REQUEST_TIMEOUT = 1000;
const OPAQUE = /^[a-f0-9]{64}$/;
const GRANT = /^[a-f0-9]{32}$/;
const NAMED = /^[a-z0-9_-]{1,64}$/;
const unavailable = () => new Error('Protected reader channel unavailable');

function attemptClose(operation) {
  // Each inherited handle gets its own attempt. The supervising launcher,
  // not the stream's return value or flags, verifies actual handle/child exit.
  try { Promise.resolve(operation()).catch(() => {}); } catch { /* Remain closed. */ }
}

function normalizeRequest(request, statusRead) {
  if (!request || typeof request !== 'object' ||
      Object.keys(request).sort().join(',') !== 'permission,phase,requestId') return null;
  const {requestId,permission,phase}=request;
  if (typeof requestId !== 'string' || !OPAQUE.test(requestId) || /^0+$/.test(requestId) ||
      (statusRead ? permission!==3 || phase!=='status' :
        (permission!==2 && permission!==3) || (phase!=='read' && phase!=='reply'))) return null;
  return {requestId,permission,phase};
}

function unpack(bytes, request, seq) {
  const text = bytes.toString('utf8');
  const message = JSON.parse(text);
  if (!Array.isArray(message) || message.length !== 8 ||
      JSON.stringify(message) !== text) throw unavailable();
  const [v,n,id,permission,phase,state,row,expiresAt] = message;
  if (v !== VERSION || n !== seq || id !== request.requestId ||
      permission !== request.permission || phase !== request.phase) throw unavailable();
  if (state === 'denied' && row === null && expiresAt === 0) return null;
  const now = Date.now();
  const status=request.phase==='status';
  if (state !== 'current' || !Array.isArray(row) || (status ?
      row.length !== 2 || !Array.isArray(row[0]) || row[0].length !== 5 : row.length !== 5) ||
      !Number.isSafeInteger(expiresAt) || !(now < expiresAt && expiresAt <= now + MAX_AGE)) {
    throw unavailable();
  }
  const [tenant,instance,writerGrant,epoch,namedOperator] = status ? row[0] : row;
  if (![tenant,instance,writerGrant,namedOperator].every(v => typeof v === 'string') ||
      !OPAQUE.test(tenant) || !OPAQUE.test(instance) || !GRANT.test(writerGrant) ||
      /^0+$/.test(writerGrant) || !Number.isSafeInteger(epoch) || epoch < 1 ||
      !NAMED.test(namedOperator)) throw unavailable();
  const partition=JSON.stringify([tenant,instance,writerGrant,epoch,namedOperator]);
  if (status) {
    const body=row[1];
    if (!body || typeof body!=='object' || Array.isArray(body) || body.schema_version!==1 ||
        Object.keys(body).sort().join(',')!=='generated_at,rows,schema_version,source' ||
        !Array.isArray(body.rows) || body.rows.length!==2 || body.source?.kind!=='local_engine' ||
        Buffer.byteLength(JSON.stringify(body),'utf8')>STATUS_BODY_CAP) throw unavailable();
    // Exact detailed v1 field checks again at the Web parser. No routing
    // identity or epoch is returned with the status envelope.
    return {receipt:Object.freeze(body),expiresAt,partition};
  }
  return {receipt:Object.freeze({requestId:id,permission,phase,namedOperator,
    dataset:Object.freeze({tenant,instance,writerGrant,epoch})}),expiresAt,partition};
}

export function openProtectedReader(input, output) {
  const ended = new AbortController();
  const scratch = Buffer.alloc(STATUS_CAP);
  const seen = new Set();
  const expiry = new WeakMap();
  let active, statusPartition, count = 0, used = 0;
  let statusReads=[];

  function settle(ok, value) {
    const wait = active;
    if (!wait) return;
    active = undefined;
    scratch.fill(0, 0, used);
    used = 0;
    clearTimeout(wait.timer);
    wait.signal?.removeEventListener('abort', close);
    if (ok) wait.resolve(value);
    else wait.reject(unavailable());
  }

  function close() {
    if (ended.signal.aborted) return;
    ended.abort();
    statusReads=[];
    settle(false);
    attemptClose(() => { if (!input.destroyed) return input.destroy(); });
    attemptClose(() => { if (!output.writableEnded && !output.destroyed) return output.end(); });
  }

  input.on('data', (chunk) => {
    const limit=active?.request.phase==='status' ? STATUS_CAP : CAP;
    if (!active || !Buffer.isBuffer(chunk) || chunk.length > limit - used) return close();
    chunk.copy(scratch, used);
    used += chunk.length;
    const lf = scratch.subarray(0, used).indexOf(10);
    if (lf < 0) { if (used === limit) close(); return; }
    if (lf !== used - 1) return close();
    try {
      const result = unpack(scratch.subarray(0, lf), active.request, count);
      if (result) {
        if (active.request.permission===3 && statusPartition && result.partition!==statusPartition) return close();
        expiry.set(result.receipt,{wall:result.expiresAt,
          monotonic:performance.now()+Math.max(0,result.expiresAt-Date.now())});
      }
      if (active.request.permission===3) {
        if (!result) statusReads=[];
        else if (active.request.phase==='read') {
          statusPartition=result.partition;
          statusReads=statusReads.filter(isFresh).slice(-(STATUS_PENDING_READS-1));
          statusReads.push(result.receipt);
        }
      }
      settle(true, result?.receipt ?? null);
    } catch {
      close();
    }
  });
  input.on('error', close).once('end', close).once('close', close);
  output.on('error', close).once('close', close);

  function dispatch(raw, signal, statusRead) {
    const request = normalizeRequest(raw,statusRead);
    if (ended.signal.aborted || !!active || count >= MAX_REQUESTS ||
        !request || seen.has(request.requestId) ||
        (signal !== undefined && (!(signal instanceof AbortSignal) || signal.aborted))) {
      return Promise.reject(unavailable());
    }
    return new Promise((resolve, reject) => {
      count++;
      seen.add(request.requestId);
      active = {request,signal,resolve,reject,timer:setTimeout(close, REQUEST_TIMEOUT)};
      signal?.addEventListener('abort', close, {once:true});
      try {
        output.write(JSON.stringify([VERSION,count,request.requestId,request.permission,request.phase]) + '\n',
          (err) => { if (err) close(); });
      } catch {
        close();
      }
    });
  }
  function isFresh(receipt) {
    const deadline=expiry.get(receipt);
    return !ended.signal.aborted && !!deadline &&
      Date.now() < deadline.wall && performance.now() < deadline.monotonic;
  }
  function authorize(raw,signal) {
    return dispatch(raw,signal,false);
  }
  function readStatus(signal) {
    statusReads=statusReads.filter(isFresh);
    if (!statusReads.length || ended.signal.aborted || active) return Promise.reject(unavailable());
    let requestId;
    try {
      requestId=Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(32))).toString('hex');
    } catch {
      return Promise.reject(unavailable());
    }
    statusReads.shift();
    return dispatch({requestId,permission:3,phase:'status'},signal,true);
  }
  return Object.freeze({authorize,readStatus,isFresh,signal:ended.signal,close});
}