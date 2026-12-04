import type { ValidationIssue } from '@secure360/shared';
import type { Request, RequestHandler } from 'express';
import { z } from 'zod';
import { validationError } from './app-error';

type Location = 'body' | 'query' | 'params';
const LOCATIONS: readonly Location[] = ['params', 'query', 'body'];

/** The schemas of one route. A location without a schema accepts nothing: no body, no query, no params. */
export type RequestSchemas = Partial<Record<Location, z.ZodType>>;

export type ValidatedInput<S extends RequestSchemas> = {
  readonly [K in keyof S]: S[K] extends z.ZodType ? z.output<S[K]> : never;
};

// A transform or refine wraps the object in a pipe; strictness belongs to the object inside.
function innerObject(schema: z.ZodType): z.ZodType {
  const def = (schema as { def: { type: string; in?: z.ZodType } }).def;
  return def.type === 'pipe' && def.in !== undefined ? innerObject(def.in) : schema;
}

/** AGENTS.md rule 4, checked once at startup: a non-strict schema would let a client set fields it must not. */
function assertStrict(location: Location, schema: z.ZodType): void {
  const inner = innerObject(schema);
  const catchall = inner instanceof z.ZodObject ? inner.def.catchall : undefined;
  if (catchall?._zod.def.type !== 'never') {
    throw new TypeError(`validate: the ${location} schema must be a z.object(...).strict()`);
  }
}

// Location and kind only, never the rejected value (L2 Table 7). The location prefix tells the client where.
function toIssues(location: Location, error: z.ZodError): ValidationIssue[] {
  return error.issues.map((issue) => ({
    path: [location, ...issue.path.map(String)].join('.'),
    code: issue.code,
  }));
}

// express.json leaves req.body undefined without a JSON content type; the simple query parser gives {}.
function isEmpty(value: unknown): boolean {
  return (
    value === undefined ||
    (typeof value === 'object' && value !== null && Object.keys(value).length === 0)
  );
}

function readLocation(req: Request, location: Location): unknown {
  return location === 'body' ? req.body : location === 'query' ? req.query : req.params;
}

/**
 * Validates params, query and body against strict Zod schemas from @secure360/shared and stores the parsed values
 * in req.validated (Express 5 makes req.query a getter, so it cannot be replaced). All failures of a request are
 * reported together as one VALIDATION_ERROR.
 */
export function validate(schemas: RequestSchemas): RequestHandler {
  for (const location of LOCATIONS) {
    const schema = schemas[location];
    if (schema !== undefined) assertStrict(location, schema);
  }
  return async (req, _res, next) => {
    const issues: ValidationIssue[] = [];
    const validated: Partial<Record<Location, unknown>> = {};
    for (const location of LOCATIONS) {
      const schema = schemas[location];
      const value = readLocation(req, location);
      if (schema === undefined) {
        if (!isEmpty(value)) issues.push({ path: location, code: 'unrecognized_keys' });
        continue;
      }
      // safeParseAsync: an async refine in a shared schema must not throw "use parseAsync" at request time.
      const result = await schema.safeParseAsync(value);
      if (result.success) validated[location] = result.data;
      else issues.push(...toIssues(location, result.error));
    }
    if (issues.length > 0) {
      next(validationError(issues));
      return;
    }
    req.validated = validated;
    next();
  };
}

/** The values validate() parsed for this route; `schemas` is the same object passed to validate(), for the type. */
export function validatedOf<S extends RequestSchemas>(
  req: Request,
  _schemas: S,
): ValidatedInput<S> {
  if (req.validated === undefined) throw new TypeError('validate is not mounted on this route');
  return req.validated as ValidatedInput<S>;
}
