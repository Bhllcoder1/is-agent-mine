/** Name of the HTTP header that carries the signature. */
export declare const HEADER: "is-agent-mine-auth";

export type Kind = "user" | "agent";

/** The credential file. It is secret. */
export interface Credential {
  kind: Kind;
  id: string;
  owner?: string;
  key_id: string;
  generation: number;
  key: string;
}

export interface FieldRule {
  /** Who must send the field: "user", "agent" or both. */
  required?: readonly string[];
  /** Accepted values. null or absent: any text of 1 to 200 characters. */
  allowed?: readonly string[] | null;
}

/** The settings file that the server uses too. It is not secret. */
export interface Policy {
  audience: string;
  /** HTTP header names. Default: "content-encoding" and "content-type". */
  signed_headers?: readonly string[];
  max_age?: number;
  fields?: Readonly<Record<string, FieldRule>>;
}

export type Fields = Readonly<Record<string, string>>;

export interface SignRequest {
  method: string;
  /** Percent-encoded path and query, exactly as sent. For example "/v1/items?q=%C3%BC". */
  target: string;
  /**
   * All headers that the policy signs, with the values that are really sent. A header that you leave out is signed
   * as absent. By default this matters for Content-Type and Content-Encoding.
   */
  headers?: Headers | Iterable<readonly [string, string]> | Readonly<Record<string, string>>;
  /** The exact body as sent. A string is encoded as UTF-8. */
  body?: string | ArrayBuffer | ArrayBufferView;
  fields?: Fields;
  /** Unix time in seconds, not milliseconds. Default: the current time. */
  now?: number;
  /** One-time value. Default: random. Never use a value twice. */
  nonce?: string;
}

type FetchFunction = (...args: Parameters<typeof fetch>) => ReturnType<typeof fetch>;

export interface FetchOptions {
  /** Pass a function when values change between requests. */
  fields?: Fields | (() => Fields | Promise<Fields>);
  /** Function that sends the signed request. It must obey `redirect: "manual"`. Default: the global fetch. */
  fetch?: FetchFunction;
}

/** Read the text of a credential file, or its parsed JSON. Throws TypeError if it is not valid. */
export declare function parseCredential(input: string | Credential): Required<Credential>;

/**
 * Read the text of a policy file, or its parsed JSON. Throws TypeError if it is not valid.
 * Prefer the text: a repeated name is an error there, but JSON.parse hides it.
 */
export declare function parsePolicy(input: string | Policy): Required<Policy>;

/** Throw TypeError if the values do not follow the field rules of the policy. */
export declare function checkFields(policy: string | Policy, kind: Kind, values: Fields): void;

/** Return the value of the signature header, for use with any HTTP or WebSocket library. */
export declare function sign(
  credential: string | Credential, policy: string | Policy, request: SignRequest): Promise<string>;

/**
 * Return a function with the same arguments as fetch that signs every request.
 *
 * It follows redirects on the same origin with a new signature, and throws TypeError on a redirect to another origin.
 * It throws TypeError if `init.body` is a stream.
 */
export declare function createFetch(
  credential: string | Credential, policy: string | Policy, options?: FetchOptions): FetchFunction;
