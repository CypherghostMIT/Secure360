import { Router } from 'express';
import request from 'supertest';
import { z } from 'zod';
import { UuidParamsSchema } from '@secure360/shared';
import { validate, validatedOf } from '../../src/http/validate';
import { buildTestApp, errorOf } from '../helpers/test-app';

const ID = '30000000-0000-4000-8000-0000000000a1';

const schemas = {
  params: UuidParamsSchema,
  query: z.object({ limit: z.coerce.number().int().min(1).max(100).default(20) }).strict(),
  body: z.object({ title: z.string().min(1) }).strict(),
};

function setup() {
  const router = Router();
  router.post('/items/:id', validate(schemas), (req, res) => {
    const input = validatedOf(req, schemas);
    res.json({ input, rawQuery: req.query });
  });
  const bare = {};
  router.get('/bare', validate(bare), (req, res) => {
    res.json({ input: validatedOf(req, bare) });
  });
  router.get('/unvalidated', (req, res) => {
    res.json({ input: validatedOf(req, bare) });
  });
  return buildTestApp([router]).app;
}

const inputOf = (res: { body: unknown }) => (res.body as { input: Record<string, unknown> }).input;

describe('validate', () => {
  const app = setup();

  it('passes the parsed params, query and body to the handler', async () => {
    const res = await request(app).post(`/items/${ID}?limit=5`).send({ title: 'Phishing' });

    expect(res.status).toBe(200);
    expect(inputOf(res)).toEqual({
      params: { id: ID },
      query: { limit: 5 },
      body: { title: 'Phishing' },
    });
  });

  it('applies schema defaults', async () => {
    const res = await request(app).post(`/items/${ID}`).send({ title: 'x' });

    expect(inputOf(res).query).toEqual({ limit: 20 });
  });

  it('rejects an unknown body field (.strict) without echoing its value', async () => {
    const res = await request(app)
      .post(`/items/${ID}`)
      .send({ title: 'x', organizationId: 'attacker-org' });

    expect(res.status).toBe(400);
    const error = errorOf(res);
    expect(error.code).toBe('VALIDATION_ERROR');
    expect(error.details).toEqual([{ path: 'body', code: 'unrecognized_keys' }]);
    expect(JSON.stringify(res.body)).not.toContain('attacker-org');
  });

  it('reports every failing location in one response, prefixed with its location', async () => {
    const res = await request(app).post('/items/not-a-uuid?limit=0&extra=1').send({});

    expect(res.status).toBe(400);
    const paths = errorOf(res).details?.map((issue) => issue.path);
    expect(paths).toEqual(
      expect.arrayContaining(['params.id', 'query.limit', 'query', 'body.title']),
    );
  });

  it('rejects a missing JSON body when the route expects one', async () => {
    const res = await request(app).post(`/items/${ID}`);

    expect(res.status).toBe(400);
    expect(errorOf(res).details).toEqual([{ path: 'body', code: 'invalid_type' }]);
  });

  it('rejects a body, query or params on a route that declares none', async () => {
    const withQuery = await request(app).get('/bare?x=1');
    const withBody = await request(app).get('/bare').send({ x: 1 });
    const empty = await request(app).get('/bare');

    expect(errorOf(withQuery).details).toEqual([{ path: 'query', code: 'unrecognized_keys' }]);
    expect(errorOf(withBody).details).toEqual([{ path: 'body', code: 'unrecognized_keys' }]);
    expect(empty.status).toBe(200);
  });

  it('turns a missing validate() into a 500, never into unvalidated input', async () => {
    const res = await request(app).get('/unvalidated');

    expect(res.status).toBe(500);
    expect(errorOf(res).code).toBe('INTERNAL_ERROR');
  });

  describe('startup check', () => {
    it('refuses a schema without .strict()', () => {
      expect(() => validate({ body: z.object({ title: z.string() }) })).toThrow(/strict/);
    });

    it('refuses a schema that is not an object', () => {
      expect(() => validate({ body: z.array(z.string()) })).toThrow(/strict/);
    });

    it('accepts a strict object wrapped in a transform or refine', () => {
      const strict = z.object({ a: z.string() }).strict();
      expect(() => validate({ body: strict.transform((v) => v.a) })).not.toThrow();
      expect(() => validate({ body: strict.refine((v) => v.a !== '') })).not.toThrow();
    });

    it('accepts strict schemas extended or made partial', () => {
      const strict = z.object({ a: z.string() }).strict();
      expect(() => validate({ body: strict.extend({ b: z.number() }).partial() })).not.toThrow();
    });
  });
});
