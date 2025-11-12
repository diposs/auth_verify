import { createPublicKey, verify,createHmac  } from "crypto";
import { client_redis } from './redis_conn.mjs';
import { LRUCache } from "lru-cache";
import { log } from "./logger.mjs"; 


const id = process.env.clientId;
const secret = process.env.key2;
// if (!id) throw new Error("clientId environment variable is not set.");
const jwks_string = process.env.keys_jwt;
// if (!jwks_string) throw new Error("keys_jwt environment variable is not set.");
const jwks = JSON.parse(jwks_string);
const publicKeyCache = new Map();
for (const key of jwks.keys) {
	const publicKey = await createPublicKey({ key, format: 'jwk' });
	publicKeyCache.set(key.kid, publicKey);
}
const cache = new LRUCache({ max: 10000, ttl: 1000 * 60 * 12 });

async function pub_cache(input, payload) {
    const string_payload = JSON.stringify(payload);
    await client_redis.execute( client_redis => client_redis.set(`jwt_${input}`, string_payload, { NX: true, EXAT: payload.exp }));
}

function constantTimeEquals(a, b) {
    if (a.length !== b.length) {
        return false;
    }
    let xor = 0;
    for (let i = 0; i < a.length; i++) {
        xor |= (a.charCodeAt(i) ^ b.charCodeAt(i));
    }
    return xor === 0;
}

function isPayloadValid_hmac(payload) {
    if (!payload) return false;
    const now = Date.now();
    return (
        payload.exp * 1000 > now &&
        now > payload.iat * 1000
    );
}

function isPayloadValid(payload) {
    if (!payload) return false;
    const now = Date.now();
    return (
        payload.token_use === 'access' &&
        payload.exp * 1000 > now &&
        now > payload.iat * 1000 &&
        payload.client_id === id
    );
}

export async function verifyJwt(token) {
    try {
        if (typeof token !== 'string') {
            throw new Error('JWT must be a string.');
        }
        const hit = cache.get(token);
        if (hit) {
			if (token.startsWith('ewogIC')){
				if (isPayloadValid_hmac(hit)){
					return hit;
				} else {
					throw new Error('Cached token is no longer valid.');
				}
			}
			if (isPayloadValid(hit)){
				return hit;
			} else {
				throw new Error('Cached token is no longer valid.');
			}
        }
        const cachedPayloadJSON = await client_redis.execute( client_redis => client_redis.get(`jwt_${token}`));
        if (cachedPayloadJSON) {
            const payload = JSON.parse(cachedPayloadJSON);
			if (token.startsWith('ewogIC')){
				if (isPayloadValid_hmac(payload)){
					void cache.set(token, payload);
					return payload;
				} else {
					throw new Error('Cached token is no longer valid.');
				}
			}
            if (isPayloadValid(payload)) {
                void cache.set(token, payload);
                return payload;
            } else {
                throw new Error('Cached token is no longer valid.');
            }
        }        
        const [headerB64, payloadB64, signatureB64] = token.split('.');
        if (!headerB64 || !payloadB64 || !signatureB64) {
            throw new Error("Invalid JWT format.");
        }
		const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString());
		if (token.startsWith('ewogIC')) {
			const signingInput = `${headerB64}.${payloadB64}`;
            
            const expectedSignature = createHmac('sha256', secret).update(signingInput).digest('base64url');
            if (!constantTimeEquals(signatureB64, expectedSignature)) {
                throw new Error('Signature verification failed.');
            }
			if (isPayloadValid_hmac(payload)) {
				void pub_cache(token, payload)
				void cache.set(token, payload);
				return payload;
			} else {
				throw new Error('Token claims validation failed after signature verification.');
			}
		}
        const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString());
        const publicKey = publicKeyCache.get(header.kid);
        if (!publicKey) {
            throw new Error(`Public key not found for header kid`);
        }
        const isVerified = verify(
            'RSA-SHA256',
            Buffer.from(`${headerB64}.${payloadB64}`),
            publicKey,
            Buffer.from(signatureB64, 'base64url')
        );
        if (!isVerified) {
            throw new Error('Invalid token signature.');
        }
        if (isPayloadValid(payload)) {
            void pub_cache(token, payload)
            void cache.set(token, payload);
            return payload;
        } else {
            throw new Error('Token claims validation failed after signature verification.');
        }
    } catch (error) {
		log.error(error);
        throw new Error('Token verification failed.'); 
    }
}
