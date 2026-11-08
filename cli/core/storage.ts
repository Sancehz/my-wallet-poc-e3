import { openDB } from "idb";
import type { Document, Identity } from "./credentials";
export interface IssuerState {
	identity: Identity;
	holderDid: string;
	statusList: Document;
	nextIndex: number;
	issued: Document[];
}
export interface WalletState {
	credentials: Document[];
}
export interface Settings {
	trustedIssuers: string[];
}
export async function database() {
	return openDB("my-wallet-e3-v1", 1, {
		upgrade(db) {
			db.createObjectStore("issuer");
			db.createObjectStore("wallet");
			db.createObjectStore("settings");
		},
	});
}
export async function readStore<T>(
	store: "issuer" | "wallet" | "settings"
): Promise<T | undefined> {
	const db = await database();
	try {
		return await db.get(store, "state");
	} finally {
		db.close();
	}
}
export async function writeStore(
	store: "issuer" | "wallet" | "settings",
	value: unknown
) {
	const db = await database();
	try {
		await db.put(store, value, "state");
	} finally {
		db.close();
	}
}
export async function clearDemo() {
	const db = await database();
	try {
		const tx = db.transaction(["issuer", "wallet", "settings"], "readwrite");
		await Promise.all(
			[...tx.objectStoreNames].map((name) => tx.objectStore(name).clear())
		);
		await tx.done;
	} finally {
		db.close();
	}
}
