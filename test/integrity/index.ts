import { readFile } from "node:fs/promises";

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

async function loadJSON<T>(filename: string): Promise<T> {
    const content = await readFile(filename, "utf8");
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


(async () => {

    let i, f : number;
    
    let source_prompt = (await loadJSON<any>("./keygen_prompt.json"))["testGroups"];
    let source_result = (await loadJSON<any>("./keygen_result.json"))["testGroups"];
    
    /*
    
    for(f = 0; f < source_prompt.length as unknown as Number; f++){
        const prompts = source_prompt[f];
        const results = source_result[f];
        const sphincsName = prompts.parameterSet as string;
        const sphincs = getSphincs(sphincsName);

        for(i = 0; i < prompts.tests.length as unknown as Number; i++){
            const input : { skSeed : string, skPrf : string, pkSeed : string} = prompts.tests[i];
            const expectedOutput : {sk : string, pk : string} = results.tests[i];

            const result = sphincs.keygen(hexToBytes(input.skSeed), hexToBytes(input.skPrf), hexToBytes(input.pkSeed));

            const isOk = (bytesToHex(result.publicKey) == expectedOutput.pk) && (bytesToHex(result.secretKey) == expectedOutput.sk)
        }

        console.log(sphincsName);
    }
    */

    source_prompt = (await loadJSON<any>("./sign_prompt.json"))["testGroups"];
    source_result = (await loadJSON<any>("./sign_result.json"))["testGroups"];

    for(f = 0; f < source_prompt.length as unknown as Number; f++){
        const prompts = source_prompt[f];
        const results = source_result[f];
        const sphincsName = prompts.parameterSet as string;
        const sphincs = getSphincs(sphincsName);

        const isInternal : boolean = prompts.signatureInterface == "internal";

        for(i = 0; i < prompts.tests.length as unknown as Number; i++){
            const input : { sk : string, message : string, context : string, hashAlg : string, tcId : number, additionalRandomness : string } = prompts.tests[i];
            const expectedOutput : string = results.tests[i].signature;

            if(input.hashAlg)
                continue;
            
            const result = sphincs.sign(
                hexToBytes(input.message),
                hexToBytes(input.sk),
                input.additionalRandomness ? hexToBytes(input.additionalRandomness) : undefined,
                input.context ? hexToBytes(input.context) : undefined,
                true,
                isInternal
            );

            const isOk = bytesToHex(result) == expectedOutput;
            if(!isOk)
                console.log("error at", input.tcId);
        }

        console.log(sphincsName);
    }

    source_prompt = (await loadJSON<any>("./verify_prompt.json"))["testGroups"];
    source_result = (await loadJSON<any>("./verify_result.json"))["testGroups"];

    /*
    for(f = 0; f < source_prompt.length as unknown as Number; f++){
        const prompts = source_prompt[f];
        const results = source_result[f];
        const sphincsName = prompts.parameterSet as string;
        const sphincs = getSphincs(sphincsName);

        const isInternal : boolean = prompts.signatureInterface == "internal";

        for(i = 0; i < prompts.tests.length as unknown as Number; i++){
            const input : { pk : string, message : string, context : string, signature : string, tcId : number, hashAlg : string} = prompts.tests[i];
            const expectedOutput : boolean = results.tests[i].testPassed;
            
            if(input.hashAlg)
                continue;

            
            const result = sphincs.verify(
                hexToBytes(input.message),
                hexToBytes(input.pk),
                hexToBytes(input.signature),
                input.context ? hexToBytes(input.context) : undefined,
                isInternal
            );

            const isOk = result == expectedOutput;
            if(!isOk)
                console.log("error at", input.tcId);
        }

        console.log(sphincsName);
    }
    */

})();