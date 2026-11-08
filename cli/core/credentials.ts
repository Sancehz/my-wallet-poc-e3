import * as vc from "@digitalbazaar/vc";
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/ecdsa-rdfc-2019-cryptosuite";
import {
	BitstringStatusList,
	createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { contexts as credentialContexts } from "@digitalbazaar/credentials-context";
import { contexts as integrityContexts } from "@digitalbazaar/data-integrity-context";
import { contexts as multikeyContexts } from "@digitalbazaar/multikey-context";
import { driver } from "@digitalbazaar/did-method-key";
import jsigs from "jsonld-signatures";
import didContext from "./contexts/did.json";

export type Document = Record<string, any>;
export interface Identity {
	did: string;
	key: Document;
}
export interface PublicEvidence {
	credential: Document;
	statusList: Document | null;
}
export interface Check {
	id: string;
	label: string;
	state: "pass" | "fail" | "pending";
	detail: string;
}
export type Outcome =
	| "valida"
	| "alterada"
	| "revocada"
	| "expirada"
	| "emisor_no_confiable"
	| "no_verificable"
	| "formato_invalido";
export interface Verification {
	outcome: Outcome;
	accepted: boolean;
	checkedAt: string;
	checks: Check[];
}
export const LABELS: Record<Outcome, string> = {
	valida: "Credencial válida",
	alterada: "Credencial alterada",
	revocada: "Credencial revocada",
	expirada: "Credencial expirada",
	emisor_no_confiable: "Emisor no confiable",
	no_verificable: "No verificable",
	formato_invalido: "Formato no admitido",
};
export const PROFILE = {
	model: "W3C VCDM 2.0",
	suite: "ecdsa-rdfc-2019",
	curve: "P-256",
	listLength: 131072,
};
export const VOCAB = {
	DemoCredential: "https://mywallet.example/vocab#DemoCredential",
	achievement: "https://mywallet.example/vocab#achievement",
	category: "https://mywallet.example/vocab#category",
	recipientName: "https://mywallet.example/vocab#recipientName",
	issuerName: "https://mywallet.example/vocab#issuerName",
};
export const TEMPLATES = {
	tecnica: {
		name: "Desarrollo de software",
		achievement: "Fundamentos de desarrollo web seguro",
		category: "Formación técnica",
	},
	cultural: {
		name: "Cultura y comunidad",
		achievement: "Participación en extensión cultural comunitaria",
		category: "Formación integral",
	},
};
export const clone = <T>(value: T): T => structuredClone(value);
const resolver = driver();
resolver.use({
	multibaseMultikeyHeader: "zDna",
	fromMultibase: EcdsaMultikey.from,
});
const contexts = new Map<string, Document>([
	...credentialContexts,
	...integrityContexts,
	...multikeyContexts,
	["https://www.w3.org/ns/did/v1", didContext],
]);

export function documentLoader(statusList?: Document | null) {
	return async (url: string) => {
		let document;
		if (contexts.has(url)) document = contexts.get(url);
		else if (url.startsWith("did:key:") && url.length < 250)
			document = await resolver.get({ url });
		else if (statusList && url === statusList.id) document = statusList;
		else throw new Error(`Recurso no permitido o no disponible: ${url}`);
		return { contextUrl: null, documentUrl: url, document: clone(document) };
	};
}

export async function createIdentity(): Promise<Identity> {
	const pair = await EcdsaMultikey.generate({ curve: "P-256" });
	const did = `did:key:${pair.publicKeyMultibase}`;
	pair.controller = did;
	pair.id = `${did}#${pair.publicKeyMultibase}`;
	return {
		did,
		key: await pair.export({
			publicKey: true,
			secretKey: true,
			includeContext: true,
		}),
	};
}

export async function sign(
	credential: Document,
	identity: Identity
): Promise<Document> {
	const pair = await EcdsaMultikey.from(identity.key);
	return vc.issue({
		credential: clone(credential),
		suite: new DataIntegrityProof({ signer: pair.signer(), cryptosuite }),
		documentLoader: documentLoader(),
	});
}

export async function createStatusList(
	identity: Identity,
	id: string
): Promise<Document> {
	const list = new BitstringStatusList({ length: PROFILE.listLength });
	const unsigned = await createCredential({
		id,
		list,
		statusPurpose: "revocation",
	});
	return sign(
		{
			...unsigned,
			issuer: identity.did,
			validFrom: new Date(Date.now() - 1000).toISOString(),
		},
		identity
	);
}

export async function issueCredential(options: {
	issuer: Identity;
	holderDid: string;
	statusList: Document;
	index: number;
	template: keyof typeof TEMPLATES;
	validFrom?: string;
	validUntil?: string;
}): Promise<Document> {
	const { issuer, holderDid, statusList, index, template } = options;
	if (!Number.isInteger(index) || index < 0 || index >= PROFILE.listLength)
		throw new Error("Índice de estado fuera de rango.");
	if (statusList.issuer !== issuer.did)
		throw new Error("El emisor no controla la lista.");
	const preset = TEMPLATES[template];
	return sign(
		{
			"@context": ["https://www.w3.org/ns/credentials/v2", VOCAB],
			id: `urn:uuid:${crypto.randomUUID()}`,
			type: ["VerifiableCredential", "DemoCredential"],
			name: preset.name,
			issuer: issuer.did,
			issuerName: "Instituto Horizonte · institución ficticia",
			validFrom: options.validFrom ?? new Date(Date.now() - 1000).toISOString(),
			validUntil:
				options.validUntil ??
				new Date(Date.now() + 365 * 86400000).toISOString(),
			credentialSubject: {
				id: holderDid,
				recipientName: "Alex Mora · persona ficticia",
				achievement: preset.achievement,
				category: preset.category,
			},
			credentialStatus: {
				id: `${statusList.id}#${index}`,
				type: "BitstringStatusListEntry",
				statusPurpose: "revocation",
				statusListIndex: String(index),
				statusListCredential: statusList.id,
			},
		},
		issuer
	);
}

export async function revokeCredential(
	credential: Document,
	statusList: Document,
	issuer: Identity
): Promise<Document> {
	if (
		credential.issuer !== issuer.did ||
		statusList.issuer !== issuer.did ||
		credential.credentialStatus.statusListCredential !== statusList.id
	)
		throw new Error("La credencial no pertenece a este emisor o lista.");
	const list = await BitstringStatusList.decode({
		encodedList: statusList.credentialSubject.encodedList,
	});
	list.setStatus(Number(credential.credentialStatus.statusListIndex), true);
	const unsigned = await createCredential({
		id: statusList.id,
		list,
		statusPurpose: "revocation",
	});
	return sign(
		{ ...unsigned, issuer: issuer.did, validFrom: new Date().toISOString() },
		issuer
	);
}

export function alteredCopy(credential: Document): Document {
	const copy = clone(credential);
	copy.credentialSubject.achievement = "Logro modificado sin autorización";
	return copy;
}

const issuerId = (c: Document) =>
	typeof c.issuer === "string" ? c.issuer : c.issuer?.id;
async function verifyProof(c: Document) {
	if (
		c.proof?.cryptosuite !== PROFILE.suite ||
		c.proof?.type !== "DataIntegrityProof" ||
		c.proof?.proofPurpose !== "assertionMethod"
	)
		return false;
	const result = await jsigs.verify(c, {
		suite: new DataIntegrityProof({ cryptosuite }),
		purpose: new vc.CredentialIssuancePurpose(),
		documentLoader: documentLoader(),
	});
	return result.verified === true;
}
function validDate(value: unknown) {
	return (
		typeof value === "string" &&
		/^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(value) &&
		Number.isFinite(Date.parse(value))
	);
}
function shape(c: Document) {
	if (!c || Array.isArray(c) || typeof c !== "object") return false;
	const cs = c.credentialStatus;
	const vocab = c["@context"]?.[1];
	const knownVocab =
		vocab &&
		typeof vocab === "object" &&
		!Array.isArray(vocab) &&
		Object.keys(vocab).length === Object.keys(VOCAB).length &&
		Object.entries(VOCAB).every(([k, v]) => vocab[k] === v);
	return (
		Array.isArray(c["@context"]) &&
		c["@context"].length === 2 &&
		c["@context"][0] === "https://www.w3.org/ns/credentials/v2" &&
		knownVocab &&
		Array.isArray(c.type) &&
		c.type.includes("VerifiableCredential") &&
		c.type.includes("DemoCredential") &&
		typeof c.id === "string" &&
		c.id.startsWith("urn:uuid:") &&
		typeof c.name === "string" &&
		typeof issuerId(c) === "string" &&
		issuerId(c).startsWith("did:key:") &&
		c.credentialSubject &&
		typeof c.credentialSubject.id === "string" &&
		typeof c.credentialSubject.achievement === "string" &&
		validDate(c.validFrom) &&
		validDate(c.validUntil) &&
		Date.parse(c.validUntil) > Date.parse(c.validFrom) &&
		cs?.type === "BitstringStatusListEntry" &&
		cs.statusPurpose === "revocation" &&
		typeof cs.statusListCredential === "string" &&
		/^https?:\/\//.test(cs.statusListCredential) &&
		typeof cs.statusListIndex === "string" &&
		/^(0|[1-9]\d*)$/.test(cs.statusListIndex) &&
		Number(cs.statusListIndex) < PROFILE.listLength &&
		typeof c.proof?.verificationMethod === "string"
	);
}

export async function verifyCredential(
	input: unknown,
	options: {
		trustedIssuers: string[];
		statusList?: Document | null;
		now?: Date;
	}
): Promise<Verification> {
	const checks: Check[] = [
		{
			id: "structure",
			label: "Estructura de la credencial",
			state: "pending",
			detail: "Perfil W3C VCDM 2.0",
		},
		{
			id: "signature",
			label: "Firma e integridad",
			state: "pending",
			detail: "ECDSA P-256 · Data Integrity",
		},
		{
			id: "authorization",
			label: "Clave autorizada",
			state: "pending",
			detail: "Relación assertionMethod del DID",
		},
		{
			id: "trust",
			label: "Confianza del emisor",
			state: "pending",
			detail: "Lista local de emisores permitidos",
		},
		{
			id: "dates",
			label: "Vigencia",
			state: "pending",
			detail: "Fechas de inicio y vencimiento",
		},
		{
			id: "status",
			label: "Estado y revocación",
			state: "pending",
			detail: "Lista de estado firmada",
		},
	];
	const now = options.now ?? new Date();
	const done = (outcome: Outcome): Verification => ({
		outcome,
		accepted: outcome === "valida",
		checkedAt: now.toISOString(),
		checks,
	});
	const mark = (id: string, pass: boolean, detail: string) =>
		Object.assign(checks.find((c) => c.id === id)!, {
			state: pass ? "pass" : "fail",
			detail,
		});
	const c = input as Document;
	if (!shape(c)) {
		mark("structure", false, "JSON incorrecto o fuera del perfil de esta PoC.");
		return done("formato_invalido");
	}
	mark(
		"structure",
		true,
		"Campos, contextos y referencia de estado admitidos."
	);
	let proofOK = false;
	try {
		proofOK = await verifyProof(c);
	} catch {
		/* Invalid proofs are untrusted input. */
	}
	if (!proofOK) {
		mark(
			"signature",
			false,
			"La prueba no valida los datos y la autorización del emisor."
		);
		return done("alterada");
	}
	mark(
		"signature",
		true,
		"La firma corresponde exactamente a los datos recibidos."
	);
	mark(
		"authorization",
		true,
		"La clave está autorizada por el DID del emisor para emitir."
	);
	if (!options.trustedIssuers.includes(issuerId(c))) {
		mark("trust", false, "El emisor no está en la lista de confianza local.");
		return done("emisor_no_confiable");
	}
	mark("trust", true, "Emisor reconocido en esta sesión de demostración.");
	if (Date.parse(c.validUntil) <= now.getTime()) {
		mark("dates", false, "La credencial alcanzó su fecha de vencimiento.");
		return done("expirada");
	}
	if (Date.parse(c.validFrom) > now.getTime()) {
		mark("dates", false, "La credencial aún no está vigente.");
		return done("no_verificable");
	}
	mark("dates", true, "La fecha actual está dentro del período de validez.");
	const sl = options.statusList;
	try {
		if (!sl)
			throw new Error(
				"No hay evidencia de estado disponible. No implica revocación."
			);
		if (
			sl.id !== c.credentialStatus.statusListCredential ||
			issuerId(sl) !== issuerId(c)
		)
			throw new Error("La lista no corresponde a esta credencial y emisor.");
		if (
			!Array.isArray(sl.type) ||
			!sl.type.includes("BitstringStatusListCredential") ||
			sl.credentialSubject?.type !== "BitstringStatusList" ||
			sl.credentialSubject.statusPurpose !== "revocation"
		)
			throw new Error("El formato de lista no es válido.");
		if (!(await verifyProof(sl)))
			throw new Error("La firma de la lista de estado no es válida.");
		if (
			!validDate(sl.validFrom) ||
			Date.parse(sl.validFrom) > now.getTime() ||
			(sl.validUntil &&
				(!validDate(sl.validUntil) ||
					Date.parse(sl.validUntil) <= now.getTime()))
		)
			throw new Error("La lista de estado no está vigente.");
		const list = await BitstringStatusList.decode({
			encodedList: sl.credentialSubject.encodedList,
		});
		if (list.length < PROFILE.listLength)
			throw new Error("La lista no cumple el tamaño mínimo de privacidad.");
		const revoked = list.getStatus(Number(c.credentialStatus.statusListIndex));
		mark(
			"status",
			!revoked,
			revoked
				? "La lista de estados marca este credencial como revocado."
				: "Lista firmada valida, el bit de revocación esta en 0."
		);
		return done(revoked ? "revocada" : "valida");
	} catch (error) {
		mark(
			"status",
			false,
			error instanceof Error
				? error.message
				: "No fue posible comprobar el estado."
		);
		return done("no_verificable");
	}
}

export function exportEvidence(
	credential: Document,
	statusList?: Document | null
): PublicEvidence {
	return {
		credential: clone(credential),
		statusList: statusList ? clone(statusList) : null,
	};
}
export function parseImport(text: string): {
	credential: unknown;
	statusList?: Document | null;
} {
	if (text.length > 1024 * 1024)
		throw new Error("El archivo supera el límite de 1 MB.");
	const value = JSON.parse(text);
	if (value && typeof value === "object" && "credential" in value)
		return { credential: value.credential, statusList: value.statusList };
	return { credential: value };
}
