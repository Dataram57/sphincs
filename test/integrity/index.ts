import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
    // SHA-2
    slh_dsa_sha2_128s,
    slh_dsa_sha2_128f,
    slh_dsa_sha2_192s,
    slh_dsa_sha2_192f,
    slh_dsa_sha2_256s,
    slh_dsa_sha2_256f,

    // SHAKE
    slh_dsa_shake_128s,
    slh_dsa_shake_128f,
    slh_dsa_shake_192s,
    slh_dsa_shake_192f,
    slh_dsa_shake_256s,
    slh_dsa_shake_256f
} from "../../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function loadJSON<T>(filename: string): Promise<T> {
    const content = await readFile(
        path.join(__dirname, filename),
        "utf8"
    );
    return JSON.parse(content) as T;
}

function getSphincs(name : string){
    switch(name){
        case "SLH-DSA-SHA2-128s": return slh_dsa_sha2_128s;
        case "SLH-DSA-SHA2-128f": return slh_dsa_sha2_128f;
        case "SLH-DSA-SHA2-192s": return slh_dsa_sha2_192s;
        case "SLH-DSA-SHA2-192f": return slh_dsa_sha2_192f;
        case "SLH-DSA-SHA2-256s": return slh_dsa_sha2_256s;
        case "SLH-DSA-SHA2-256f": return slh_dsa_sha2_256f;

        case "SLH-DSA-SHAKE-128s": return slh_dsa_shake_128s;
        case "SLH-DSA-SHAKE-128f": return slh_dsa_shake_128f;
        case "SLH-DSA-SHAKE-192s": return slh_dsa_shake_192s;
        case "SLH-DSA-SHAKE-192f": return slh_dsa_shake_192f;
        case "SLH-DSA-SHAKE-256s": return slh_dsa_shake_256s;
        case "SLH-DSA-SHAKE-256f": return slh_dsa_shake_256f;
    }
    return slh_dsa_sha2_128f;
}

function hexToBytes(hex: string): Uint8Array {
    if (
        typeof hex !== "string" ||
        hex.length % 2 !== 0 ||
        !/^[0-9a-f]*$/i.test(hex)
    ) {
        throw new Error("Invalid hexadecimal input");
    }

    return Uint8Array.from(
        hex.match(/.{2}/g)?.map(byte => parseInt(byte, 16)) ?? []
    );
}

function bytesToHex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("hex").toUpperCase();
}

let skipCount : number = 0;
let errorCount : number = 0;
let testCount : number = 0;

function ResetCounter(){
    testCount = skipCount = errorCount = 0;
}

function RegisterSkipTest(name : string){
    console.log("⚠️ Skip:", name)
    skipCount++;
    testCount++;
}

function RegisterTest(name : string, isOk : boolean){
    testCount++;
    if(!isOk){
        errorCount++;
        console.log("❗ Error:", name);
    }
}

function PrintTestingSummaryReset(){
    console.log("");
    console.log("----------------------------------------------------------------");
    console.log("Skipped:\t", skipCount, "\t" + Math.ceil((skipCount / testCount) * 100).toString() + "%");
    console.log("Errors:\t", errorCount, "\t" + Math.ceil((errorCount / testCount) * 100).toString() + "%", (errorCount == 0) ? "✅" : "❌");
    console.log("Total:\t", testCount);
    ResetCounter();
}

const BREAK = "================================================================";
let i : number, f : number;


async function testKeygen(){
    //keygen
    console.log(BREAK);
    console.log("                            KEYGEN");
    console.log("");
    const source_prompt = (await loadJSON<any>("./keygen_prompt.json"))["testGroups"];
    const source_result = (await loadJSON<any>("./keygen_result.json"))["testGroups"];
    for(f = 0; f < source_prompt.length as unknown as number; f++){
        const prompts = source_prompt[f];
        const results = source_result[f];
        const sphincsName = prompts.parameterSet as string;
        const sphincs = getSphincs(sphincsName);
        console.log(`Testing group: ${f} / ${source_prompt.length} - ${sphincsName}`);
        for(i = 0; i < prompts.tests.length as unknown as number; i++){
            const input : { skSeed : string, skPrf : string, pkSeed : string, tcId : number} = prompts.tests[i];
            const expectedOutput : {sk : string, pk : string} = results.tests[i];
            const result = sphincs.keygen(hexToBytes(input.skSeed), hexToBytes(input.skPrf), hexToBytes(input.pkSeed));
            const isOk = (bytesToHex(result.publicKey) == expectedOutput.pk) && (bytesToHex(result.secretKey) == expectedOutput.sk)
            RegisterTest(`${sphincsName} - ${input.tcId}`, isOk);
        }
    }
    PrintTestingSummaryReset();
}

async function testSign(){
    //sign
    console.log(BREAK);
    console.log("                             SIGN");
    console.log("");
    const source_prompt = (await loadJSON<any>("./sign_prompt.json"))["testGroups"];
    const source_result = (await loadJSON<any>("./sign_result.json"))["testGroups"];
    for(f = 0; f < source_prompt.length as unknown as number; f++){
        const prompts = source_prompt[f];
        const results = source_result[f];
        const sphincsName = prompts.parameterSet as string;
        const sphincs = getSphincs(sphincsName);
        const isInternal : boolean = prompts.signatureInterface == "internal";
        console.log(`Testing group: ${f} / ${source_prompt.length} - ${sphincsName} - ${prompts.signatureInterface}`);
        for(i = 0; i < prompts.tests.length as unknown as number; i++){
            const input : { sk : string, message : string, context : string, hashAlg : string, tcId : number, additionalRandomness : string } = prompts.tests[i];
            const expectedOutput : string = results.tests[i].signature;

            if(input.hashAlg){
                RegisterSkipTest(`${sphincsName} - ${input.tcId}`);
                continue;
            }
            
            const result = sphincs.sign(
                hexToBytes(input.message),
                hexToBytes(input.sk),
                input.additionalRandomness ? hexToBytes(input.additionalRandomness) : undefined,
                input.context ? hexToBytes(input.context) : undefined,
                true,
                isInternal
            );

            const isOk = bytesToHex(result) == expectedOutput;
            RegisterTest(`${sphincsName} - ${input.tcId}`, isOk);
        }
    }
    PrintTestingSummaryReset();
}

async function testVerify(){
    //verify
    console.log(BREAK);
    console.log("                            VERIFY");
    console.log("");
    const source_prompt = (await loadJSON<any>("./verify_prompt.json"))["testGroups"];
    const source_result = (await loadJSON<any>("./verify_result.json"))["testGroups"];
    for(f = 0; f < source_prompt.length as unknown as Number; f++){
        const prompts = source_prompt[f];
        const results = source_result[f];
        const sphincsName = prompts.parameterSet as string;
        const sphincs = getSphincs(sphincsName);
        const isInternal : boolean = prompts.signatureInterface == "internal";
        console.log(`Testing group: ${f} / ${source_prompt.length} - ${sphincsName} - ${prompts.signatureInterface}`);
        for(i = 0; i < prompts.tests.length as unknown as number; i++){
            const input : { pk : string, message : string, context : string, signature : string, tcId : number, hashAlg : string} = prompts.tests[i];
            const expectedOutput : boolean = results.tests[i].testPassed;
            if(input.hashAlg){
                RegisterSkipTest(`${sphincsName} - ${input.tcId}`);
                continue;
            }
            const result = sphincs.verify(
                hexToBytes(input.message),
                hexToBytes(input.pk),
                hexToBytes(input.signature),
                input.context ? hexToBytes(input.context) : undefined,
                isInternal
            );
            const isOk = result == expectedOutput;
            RegisterTest(`${sphincsName} - ${input.tcId}`, isOk);
        }
    }
    PrintTestingSummaryReset();
}



(async () => {
    ResetCounter();

    await testVerify();
    await testKeygen();
    await testSign();
})();