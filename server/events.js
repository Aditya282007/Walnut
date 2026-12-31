import { EventEmitter } from 'node:events';

const channels = new Map();
const abortControllers = new Map();

function channel(scanId) {
  let emitter = channels.get(scanId);
  if (!emitter) {
    emitter = new EventEmitter();
    emitter.setMaxListeners(100);
    channels.set(scanId, emitter);
  }
  return emitter;
}

export function publish(scanId, type, data = {}) {
  channel(scanId).emit('event', { type, ...data });
}

export function subscribe(scanId, listener) {
  const emitter = channel(scanId);
  emitter.on('event', listener);
  return () => {
    emitter.off('event', listener);
    if (emitter.listenerCount('event') === 0) channels.delete(scanId);
  };
}

export function registerAbort(scanId) {
  const controller = new AbortController();
  abortControllers.set(scanId, controller);
  return controller;
}

export function abortScan(scanId) {
  const controller = abortControllers.get(scanId);
  if (!controller) return false;
  controller.abort(new Error('Scan cancelled by user'));
  return true;
}

export function clearAbort(scanId) {
  abortControllers.delete(scanId);
}

export function isAborted(scanId) {
  return abortControllers.get(scanId)?.signal.aborted ?? false;
}

export function progressEvent(scanId, { phase, agent = null, status = 'progress', message, detail = null, counts = null, durationMs = null }) {
  const payload = { phase, agent, status, message, detail, counts, durationMs };
  publish(scanId, 'progress', payload);
  return payload;
}
