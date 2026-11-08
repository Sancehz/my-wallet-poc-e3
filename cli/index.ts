import { readFile, writeFile, mkdir, rename } from "node:fs/promises";
import { resolve, join } from "node:path";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import {
	alteredCopy,
	clone,
	createIdentity,
	createStatusList,
	exportEvidence,
	issueCredential,
	parseImport,
	PROFILE,
	revokeCredential,
	verifyCredential,
} from "./core/credentials";
import type { Document, Identity, Outcome } from "./core/credentials";

const argv = process.argv.slice(2);
if (argv[0] === "--") argv.shift();

const [command = "help", ...args] = argv;

function flag(name: string, fallback?: string) {
	const i = args.indexOf(`--${name}`);
	return i < 0 ? fallback : args[i + 1];
}
const directory = resolve(flag("dir", ".demo")!);
async function read(path: string) {
	return JSON.parse(await readFile(path, "utf8"));
}
async function save(path: string, data: unknown, privateFile = false) {
	await mkdir(resolve(path, ".."), { recursive: true });
	const temp = `${path}.${crypto.randomUUID()}.tmp`;
	await writeFile(temp, JSON.stringify(data, null, 2) + "\n", {
		mode: privateFile ? 0o600 : 0o644,
	});
	await rename(temp, path);
}
interface State {
	identity: Identity;
	holderDid: string;
	nextIndex: number;
	issued: Document[];
}
async function initialize() {
	const path = join(directory, "issuer.json");
	try {
		return (await read(path)) as State;
	} catch (e) {
		if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
	}
	const identity = await createIdentity();
	const holder = await createIdentity();
	const state: State = {
		identity,
		holderDid: holder.did,
		nextIndex: 0,
		issued: [],
	};
	await save(path, state, true);
	await save(join(directory, "trust.json"), [identity.did]);
	await save(
		join(directory, "status.json"),
		await createStatusList(identity, "http://127.0.0.1:4318/status/list")
	);
	return state;
}
export async function statusServer(
	statusPath: string,
	port = 0
): Promise<Server> {
	const server = createServer(async (req, res) => {
		if (req.method !== "GET" || req.url !== "/status/list") {
			res.writeHead(404);
			res.end();
			return;
		}
		try {
			const bytes = await readFile(statusPath);
			res.writeHead(200, {
				"Content-Type": "application/vc+ld+json",
				"Cache-Control": "no-store",
			});
			res.end(bytes);
		} catch {
			res.writeHead(503);
			res.end("Estado no disponible");
		}
	});
	server.listen(port, "127.0.0.1");
	await once(server, "listening");
	return server;
}
async function fetchLocalStatus(url: string) {
	const u = new URL(url);
	if (
		u.protocol !== "http:" ||
		u.hostname !== "127.0.0.1" ||
		u.pathname !== "/status/list" ||
		u.username ||
		u.password
	)
		throw new Error(
			"Solo se admite el servidor HTTP local de la PoC; usa --status para una instantánea."
		);
	const response = await fetch(u, {
		signal: AbortSignal.timeout(3000),
		redirect: "error",
	});
	if (!response.ok) throw new Error("Lista de estado no disponible.");
	return response.json();
}
async function demo() {
	const out = flag("dir") ? directory : join(directory, "scenario");
	await mkdir(out, { recursive: true });
	const issuer = await createIdentity(),
		holder = await createIdentity();
	const statusPath = join(out, "status.json");
	const server = await statusServer(statusPath);
	try {
		const address = server.address() as { port: number };
		let statusList = await createStatusList(
			issuer,
			`http://127.0.0.1:${address.port}/status/list`
		);
		await save(statusPath, statusList);
		const credential = await issueCredential({
			issuer,
			holderDid: holder.did,
			statusList,
			index: 0,
			template: "tecnica",
		});
		await save(join(out, "credential.json"), credential);
		const wallet = { credentials: [credential] };
		await save(join(out, "wallet.json"), wallet);
		const recovered = (await read(join(out, "wallet.json"))).credentials[0];
		const trust = [issuer.did];
		await save(join(out, "trust.json"), trust);
		const cases: Document[] = [];
		async function check(
			id: string,
			expected: Outcome,
			c: unknown,
			sl: Document | null,
			trustedIssuers = trust
		) {
			const result = await verifyCredential(c, {
				statusList: sl,
				trustedIssuers,
			});
			cases.push({
				id,
				expected,
				observed: result.outcome,
				passed: result.outcome === expected,
				checks: result.checks,
			});
		}
		await check(
			"RF-01-guardado-recuperacion",
			"valida",
			recovered,
			await fetchLocalStatus(statusList.id)
		);
		await check("RF-05-emision-y-firma", "valida", credential, statusList);
		const altered = alteredCopy(credential);
		await save(join(out, "altered.json"), altered);
		await check("RF-06-alteracion", "alterada", altered, statusList);
		await check("RF-06-estado-ausente", "no_verificable", credential, null);
		await check(
			"RF-06-emisor-no-confiable",
			"emisor_no_confiable",
			credential,
			statusList,
			[]
		);
		const manipulated = clone(statusList);
		manipulated.credentialSubject.encodedList += "x";
		await check(
			"RF-06-lista-manipulada",
			"no_verificable",
			credential,
			manipulated
		);
		const other = await createIdentity();
		await check(
			"RF-06-lista-otro-emisor",
			"no_verificable",
			credential,
			await createStatusList(other, statusList.id)
		);
		const expired = await issueCredential({
			issuer,
			holderDid: holder.did,
			statusList,
			index: 1,
			template: "cultural",
			validFrom: "2020-01-01T00:00:00Z",
			validUntil: "2021-01-01T00:00:00Z",
		});
		await check("RF-06-expiracion", "expirada", expired, statusList);
		await check("RNF-01-formato-invalido", "formato_invalido", {}, statusList);
		const snapshot = exportEvidence(credential, statusList);
		await save(join(out, "evidence-before-revocation.json"), snapshot);
		const publicText = JSON.stringify(snapshot);
		const noSecrets = !/secretKey|privateKey/.test(publicText);
		cases.push({
			id: "RNF-04-exportacion-sin-claves",
			expected: true,
			observed: noSecrets,
			passed: noSecrets,
		});
		statusList = await revokeCredential(credential, statusList, issuer);
		await save(statusPath, statusList);
		await check(
			"RF-06-revocacion-por-http",
			"revocada",
			credential,
			await fetchLocalStatus(statusList.id)
		);
		await save(
			join(out, "evidence-revoked.json"),
			exportEvidence(credential, statusList)
		);
		const manifest = JSON.parse(
			await readFile(new URL("../package.json", import.meta.url), "utf8")
		);
		const report = {
			project: "My Wallet · E3.2",
			generatedAt: new Date().toISOString(),
			node: process.version,
			profile: PROFILE,
			dependencies: manifest.dependencies,
			requirements: ["RF-01", "RF-05", "RF-06", "RNF-01", "RNF-04"],
			scope:
				"Datos ficticios. Estado HTTP local durante esta ejecución. Instantáneas exportadas sin garantía de actualización posterior.",
			summary: {
				total: cases.length,
				passed: cases.filter((c) => c.passed).length,
				failed: cases.filter((c) => !c.passed).length,
			},
			cases,
		};
		await save(join(out, "report.json"), report);
		console.log(
			JSON.stringify(
				{ report: join(out, "report.json"), ...report.summary },
				null,
				2
			)
		);
		if (report.summary.failed) process.exitCode = 1;
	} finally {
		await new Promise<void>((resolve, reject) =>
			server.close((e) => (e ? reject(e) : resolve()))
		);
	}
}
async function main() {
	if (command === "demo") return demo();
	if (command === "issue") {
		const state = await initialize();
		const statusList = await read(join(directory, "status.json"));
		const template = flag("template", "tecnica");
		if (template !== "tecnica" && template !== "cultural")
			throw new Error("Usa --template tecnica o cultural.");
		const credential = await issueCredential({
			issuer: state.identity,
			holderDid: state.holderDid,
			index: state.nextIndex,
			statusList,
			template,
		});
		const output = resolve(flag("out", join(directory, "credential.json"))!);
		await save(output, credential);
		await save(
			join(directory, "issuer.json"),
			{
				...state,
				nextIndex: state.nextIndex + 1,
				issued: [...state.issued, credential],
			},
			true
		);
		console.log(
			JSON.stringify({
				credential: output,
				issuer: state.identity.did,
				status: join(directory, "status.json"),
			})
		);
		return;
	}
	if (command === "serve") {
		await initialize();
		await statusServer(join(directory, "status.json"), 4318);
		console.log(
			"Lista de estado: http://127.0.0.1:4318/status/list · Ctrl+C para detener."
		);
		return;
	}
	if (command === "verify" || command === "receive") {
		const path = resolve(flag("file", join(directory, "credential.json"))!);
		const { credential, statusList: includedStatus } = parseImport(
			await readFile(path, "utf8")
		);
		let trustedIssuers: string[];
		if (flag("trust")) trustedIssuers = [flag("trust")!];
		else
			trustedIssuers = await read(
				resolve(flag("trust-file", join(directory, "trust.json"))!)
			);
		if (
			!Array.isArray(trustedIssuers) ||
			!trustedIssuers.every((x) => typeof x === "string")
		)
			throw new Error("La lista de confianza debe ser un array de DIDs.");
		let statusList = includedStatus;
		if (flag("status")) statusList = await read(resolve(flag("status")!));
		else if (
			!statusList &&
			(credential as Document)?.credentialStatus?.statusListCredential
		) {
			try {
				statusList = await fetchLocalStatus(
					(credential as Document).credentialStatus.statusListCredential
				);
			} catch {
				statusList = null;
			}
		}
		const result = await verifyCredential(credential, {
			trustedIssuers,
			statusList,
		});
		if (command === "receive" && result.accepted) {
			const walletPath = join(directory, "wallet.json");
			let wallet: { credentials: Document[] } = { credentials: [] };
			try {
				wallet = await read(walletPath);
			} catch (e) {
				if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
			}
			wallet.credentials = [
				...wallet.credentials.filter(
					(c) => c.id !== (credential as Document).id
				),
				credential as Document,
			];
			await save(walletPath, wallet);
		}
		console.log(JSON.stringify(result, null, 2));
		if (!result.accepted) process.exitCode = 1;
		return;
	}
	if (command === "revoke") {
		const state: State = await read(join(directory, "issuer.json"));
		const { credential } = parseImport(
			await readFile(
				resolve(flag("file", join(directory, "credential.json"))!),
				"utf8"
			)
		);
		const statusList = await revokeCredential(
			credential as Document,
			await read(join(directory, "status.json")),
			state.identity
		);
		await save(join(directory, "status.json"), statusList);
		console.log(
			JSON.stringify({
				revoked: (credential as Document).id,
				status: join(directory, "status.json"),
			})
		);
		return;
	}
	if (command !== "help") throw new Error(`Comando desconocido: ${command}`);
	console.log(
		"My Wallet E3.2\n\nissue [--template tecnica|cultural] [--out archivo.json]\nreceive --file archivo.json [--status status.json]\nverify --file archivo.json [--status status.json] [--trust DID | --trust-file trust.json]\nrevoke --file archivo.json\nserve\ndemo\n\nTodos admiten --dir carpeta (predeterminada: .demo). Las claves solo están en issuer.json."
	);
}
if (
	process.argv[1] &&
	resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))
) {
	main().catch((e) => {
		console.error(e instanceof Error ? e.message : String(e));
		process.exitCode = 1;
	});
}
