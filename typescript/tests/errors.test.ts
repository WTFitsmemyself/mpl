import { describe, it, expect } from 'vitest';
import {
  MplError,
  SchemaFidelityError,
  QomBreachError,
  UnknownStypeError,
  NegotiationError,
  ConnectionError,
  HashMismatchError,
  PolicyDeniedError,
} from '../src/index';

const cases: Array<[MplError, string, string, string[]]> = [
  [new MplError('E-TEST', 'boom'), 'MplError', 'E-TEST', ['error', 'message']],
  [
    new SchemaFidelityError('org.calendar.Event.v1', [{ path: 'title', message: 'required' }]),
    'SchemaFidelityError',
    'E-SCHEMA-FIDELITY',
    ['error', 'message', 'stype', 'validation_errors'],
  ],
  [
    new QomBreachError('latency', { p95: 120 }, [{ metric: 'p95', actual: 120, threshold: 100 }]),
    'QomBreachError',
    'E-QOM-BREACH',
    ['error', 'message', 'profile', 'metrics', 'failures'],
  ],
  [
    new UnknownStypeError('org.calendar.Nope.v9'),
    'UnknownStypeError',
    'E-UNKNOWN-STYPE',
    ['error', 'message', 'stype'],
  ],
  [
    new NegotiationError(['a.v1'], ['b.v1']),
    'NegotiationError',
    'E-NEGOTIATION-FAILED',
    ['error', 'message', 'client_stypes', 'server_stypes'],
  ],
  [
    new ConnectionError('http://localhost:9443', 'ECONNREFUSED'),
    'ConnectionError',
    'E-CONNECTION',
    ['error', 'message', 'endpoint', 'cause'],
  ],
  [
    new HashMismatchError('aa', 'bb'),
    'HashMismatchError',
    'E-HASH-MISMATCH',
    ['error', 'message', 'expected', 'actual'],
  ],
  [
    new PolicyDeniedError('finance', 'over budget', 'raise the limit'),
    'PolicyDeniedError',
    'E-POLICY-DENIED',
    ['error', 'message', 'policy', 'reason', 'remediation'],
  ],
];

describe('MplError and its subclasses', () => {
  it.each(cases)('is a named Error that carries its code and a message', (error, name, code) => {
    expect(error).toBeInstanceOf(Error);
    expect(error).toBeInstanceOf(MplError);
    expect(error.name).toBe(name);
    expect(error.code).toBe(code);
    expect(error.message).not.toBe('');
  });

  it.each(cases)('toJSON carries the code under `error` plus its own fields', (error, _name, _code, keys) => {
    const json = error.toJSON();
    expect(Object.keys(json).sort()).toEqual([...keys].sort());
    expect(json.error).toBe(error.code);
    expect(json.message).toBe(error.message);
  });
});
