/*!
 * Copyright (c) 2019-2026 Digital Bazaar, Inc.
 */
import * as bedrock from '@bedrock/core';
import * as didMethodKey from '@digitalbazaar/did-method-key';
import * as EcdsaMultikey from '@digitalbazaar/ecdsa-multikey';
import * as Ed25519Multikey from '@digitalbazaar/ed25519-multikey';
import * as vcjwt from './vcjwt.js';
import {
  generateKeyPair as _generateKeyPair,
  exportJWK,
  importJWK,
  SignJWT
} from 'jose';
import {AsymmetricKey, CapabilityAgent} from '@digitalbazaar/webkms-client';
import {createPresentation, signPresentation} from '@digitalbazaar/vc';
import {KeystoreAgent, KmsClient} from '@digitalbazaar/webkms-client';
import {agent} from '@bedrock/https-agent';
import {
  documentLoader as brDocumentLoader
} from '@bedrock/jsonld-document-loader';
import {DataIntegrityProof} from '@digitalbazaar/data-integrity';
import {decodeList} from '@digitalbazaar/vc-status-list';
import {didIo} from '@bedrock/did-io';
import {driver as DidJwkDriver} from '@digitalbazaar/did-method-jwk';
import {cryptosuite as ecdsaRdfc2019Cryptosuite} from
  '@digitalbazaar/ecdsa-rdfc-2019-cryptosuite';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {EdvClient} from '@digitalbazaar/edv-client';
import {generateCertificateChain} from './certUtils.js';
import {generateId} from 'bnid';
import {getAppIdentity} from '@bedrock/app-identity';
import {httpClient} from '@digitalbazaar/http-client';
import {httpsAgent} from '@bedrock/https-agent';
import {push} from '@bedrock/notify';
import {v4 as uuid} from 'uuid';
import {ZcapClient} from '@digitalbazaar/ezcap';

import {mockData} from './mock.data.js';

const {util: {BedrockError}} = bedrock;

const JWT_FORMAT_ALIASES = new Set([
  'application/jwt',
  'application/vc+jwt',
  'application/vp+jwt',
  'jwt_vp',
  'jwt_vp_json',
  'jwt_vc_json-ld',
  'jwt_vc_json'
]);

const VC_CONTEXT_2 = 'https://www.w3.org/ns/credentials/v2';
const TEXT_ENCODER = new TextEncoder();
const ENCODED_PERIOD = TEXT_ENCODER.encode('.');

const didKeyDriver = didMethodKey.driver();
didKeyDriver.use({
  multibaseMultikeyHeader: 'z6Mk',
  fromMultibase: Ed25519Multikey.from
});
didKeyDriver.use({
  multibaseMultikeyHeader: 'zDna',
  fromMultibase: EcdsaMultikey.from
});
didKeyDriver.use({
  multibaseMultikeyHeader: 'z82L',
  fromMultibase: EcdsaMultikey.from
});
const didJwkDriver = DidJwkDriver();
const edvBaseUrl = `${mockData.baseUrl}/edvs`;
const kmsBaseUrl = `${mockData.baseUrl}/kms`;

const FIVE_MINUTES = 1000 * 60 * 5;

// for testing push notification callback usage
export const PUSH_NOTIFICATION_CALLBACK_DATA = {
  expectedExchangeId: null,
  resolve: null
};

// create document loader with contexts for VCs from `mock.data.js`
const contexts = new Map();
contexts.set(
  'https://www.w3.org/2018/credentials/examples/v1', mockData.examplesContext);

export const documentLoader = async url => {
  const document = contexts.get(url);
  if(document !== undefined) {
    return {
      contextUrl: null,
      documentUrl: url,
      document,
      tag: 'static'
    };
  }
  return brDocumentLoader(url);
};

export function assertVpr({
  actual, expected, options = {ignoreGroups: true}
} = {}) {
  const cmp = (q1, q2) => {
    if(q1.type === q2.type) {
      return 0;
    }
    return q1.type < q2.type ? -1 : 1;
  };

  const vprs = {actual, expected};
  for(const [key, original] of Object.entries(vprs)) {
    let vpr = original;
    if(options.ignoreGroups) {
      // remove any groups
      vpr = _removeVprGroups({vpr});
    }

    if(Array.isArray(vpr.query)) {
      vpr = structuredClone(vpr);

      // sort queries by type
      vpr.query.sort(cmp);

      // normalize `credentialQuery` to object if possible
      for(const query of vpr.query) {
        if(query.credentialQuery?.length === 1) {
          query.credentialQuery = query.credentialQuery[0];
        }
      }
    }

    vprs[key] = vpr;
  }

  vprs.actual.should.deep.equal(vprs.expected);
}

// Note: `userId` left here to model how systems would potentially integrate
// with VC-API exchange services
export async function createCredentialOffer({
  /*userId, */
  credentialDefinition, credentialId, variables,
  preAuthorized, userPinRequired = false,
  capabilityAgent, workflowId, workflowRootZcap,
  credentialFormat = 'ldp_vc',
  openId = true, openIdKeyPair,
  useCredentialIds,
  useCredentialConfigurationIds,
  useCredentialOfferUri,
  useCallbackUrl = false,
  // 15 minute expiry in seconds
  ttl = 60 * 15
} = {}) {
  // create an exchange with variables based on the local user ID;
  // indicate that OID4VCI delivery is permitted
  const exchange = {
    ttl,
    // template variables
    variables: variables ? {
      issuanceDate: (new Date()).toISOString(),
      ...variables
    } : {
      credentialId: credentialId ?? `urn:uuid:${uuid()}`,
      issuanceDate: (new Date()).toISOString()
    }
  };

  if(useCallbackUrl) {
    // create a push token
    const {token} = await push.createPushToken({event: 'exchangeUpdated'});
    exchange.variables.callbackUrl = `${mockData.baseUrl}/callbacks/${token}`;
  }

  let offer;
  if(openId) {
    // build OID4VCI oauth2 config
    const oauth2 = {};
    if(openIdKeyPair) {
      oauth2.keyPair = openIdKeyPair;
    } else {
      oauth2.generateKeyPair = {algorithm: 'ES256'};
    }
    exchange.openId = {oauth2};
    if(credentialDefinition) {
      if(!Array.isArray(credentialDefinition)) {
        credentialDefinition = [credentialDefinition];
      }
      const expectedCredentialRequests = credentialDefinition.map(
        credential_definition => ({
          format: credentialFormat, credential_definition
        }));
      exchange.openId.expectedCredentialRequests = expectedCredentialRequests;
    }

    // default to using `credential_configuration_ids` if neither legacy
    // `credentials` nor offer URI is enabled
    if(!(useCredentialIds || useCredentialOfferUri)) {
      useCredentialConfigurationIds = useCredentialConfigurationIds ?? true;
    }

    // start building OID4VCI credential offer
    offer = {
      credential_issuer: '',
      grants: {}
    };
    if(useCredentialIds) {
      // legacy `offer.credentials`
      offer.credentials = credentialDefinition.map(
        credential_definition => _getCredentialConfigurationId({
          format: credentialFormat, credential_definition
        }));
    }
    if(useCredentialConfigurationIds) {
      // modern but non-preferred `offer.credential_configuration_ids`;
      // note: offer URI is preferred
      offer.credential_configuration_ids = credentialDefinition.map(
        credential_definition => _getCredentialConfigurationId({
          format: credentialFormat, credential_definition
        }));
    }

    if(preAuthorized) {
      exchange.openId.preAuthorizedCode = await generateRandom();
      const grant = {'pre-authorized_code': exchange.openId.preAuthorizedCode};
      offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'] =
        grant;
      // `user_pin_required` default is `false` per the OID4VCI spec
      if(userPinRequired) {
        grant.user_pin_required = true;
      }
    } else {
      offer.grants.authorization_code = {
        // FIXME: implement
        issuer_state: 'eyJhbGciOiJSU0Et...FYUaBy'
      };
    }
  }
  const {id: exchangeId} = await createExchange({
    url: `${workflowId}/exchanges`,
    capabilityAgent, capability: workflowRootZcap, exchange
  });

  const result = {exchangeId};

  if(openId) {
    const searchParams = new URLSearchParams();
    if(useCredentialOfferUri) {
      const uri = exchangeId + '/openid/credential-offer';
      searchParams.set('credential_offer_uri', uri);
    } else {
      offer.credential_issuer = exchangeId;
      searchParams.set('credential_offer', JSON.stringify(offer));
    }
    result.offerUrl = `openid-credential-offer://?${searchParams}`;
  }

  return result;
}

export async function createConfig({
  serviceType, url, capabilityAgent, ipAllowList, meterId, zcaps,
  configOptions = {}, oauth2 = false
} = {}) {
  if(!meterId) {
    // create a meter
    ({id: meterId} = await createMeter({capabilityAgent, serviceType}));
  }

  // create service object
  const config = {
    sequence: 0,
    controller: capabilityAgent.id,
    meterId,
    ...configOptions
  };
  if(ipAllowList) {
    config.ipAllowList = ipAllowList;
  }
  if(zcaps) {
    config.zcaps = zcaps;
  }
  if(oauth2) {
    const {baseUri} = bedrock.config.server;
    config.authorization = {
      oauth2: {
        issuerConfigUrl: `${baseUri}${mockData.oauth2IssuerConfigRoute}`
      }
    };
  }

  const zcapClient = createZcapClient({capabilityAgent});
  const response = await zcapClient.write({url, json: config});
  return response.data;
}

export async function createWorkflowConfig({
  capabilityAgent, ipAllowList, meterId, zcaps, credentialTemplates,
  steps, initialStep, oauth2 = false,
  configOptions = {credentialTemplates, steps, initialStep}
} = {}) {
  const url = `${mockData.baseUrl}/workflows`;
  return createConfig({
    serviceType: 'vc-workflow',
    url, capabilityAgent, ipAllowList, meterId, zcaps, configOptions, oauth2
  });
}

export async function createWorkflowOid4vpAuthzRequestSigningParams({
  capabilityAgent, leafConfig, returnPrivateKeyJwk = false
} = {}) {
  // auto-generate DID using `did:key`
  const publicAliasTemplate =
    'did:key:{publicKeyMultibase}#{publicKeyMultibase}';

  // generate a key for signing authz requests, either
  // `authorizationRequestPrivateKeyJwk` or
  // `signAuthorizationRequestZcap`
  let authorizationRequestPrivateKeyJwk;
  let authorizationRequestPublicKeyJwk;
  let signAuthorizationRequestZcap;
  if(returnPrivateKeyJwk) {
    const keyPair = await generateKeyPair({algorithm: 'ES256'});
    authorizationRequestPrivateKeyJwk = keyPair.privateKeyJwk;
    authorizationRequestPublicKeyJwk = keyPair.publicKeyJwk;
    const mk = await EcdsaMultikey.fromJwk({
      jwk: authorizationRequestPublicKeyJwk
    });
    const {publicKeyMultibase} = await mk.export({publicKey: true});
    const kid = `did:key:${publicKeyMultibase}#${publicKeyMultibase}`;
    authorizationRequestPrivateKeyJwk.kid = kid;
    authorizationRequestPrivateKeyJwk.alg = 'ES256';
    authorizationRequestPublicKeyJwk.kid = kid;
    authorizationRequestPublicKeyJwk.alg = 'ES256';
  } else {
    const keystoreAgent = await createKeystoreAgent({capabilityAgent});
    const signingKey = await generateAsymmetricKey({
      keystoreAgent, algorithm: 'P-256', publicAliasTemplate
    });

    // delegate issuer root zcap to workflow service
    const workflowServiceAgentUrl =
      `${mockData.baseUrl}/service-agents/${encodeURIComponent('vc-workflow')}`;
    const {data: workflowServiceAgent} = await httpClient.get(
      workflowServiceAgentUrl, {agent});

    // zcap to sign using the above key to enable signing authz requests
    signAuthorizationRequestZcap = await delegate({
      capability: createRootZcap({
        url: parseKeystoreId(signingKey.kmsId)
      }),
      controller: workflowServiceAgent.id,
      invocationTarget: signingKey.kmsId,
      delegator: capabilityAgent
    });

    // get public key
    const keyPair = await signingKey.getKeyDescription();
    authorizationRequestPublicKeyJwk = await EcdsaMultikey.toJwk({keyPair});
    authorizationRequestPublicKeyJwk.kid = signingKey.id;
    authorizationRequestPublicKeyJwk.alg = 'ES256';
  }

  // auto-generate `x5c` that includes public key for signing key
  const certificateChainEntities = await generateCertificateChain({
    leafConfig: {
      ...leafConfig,
      publicKeyJwk: authorizationRequestPublicKeyJwk
    }
  });
  const x5c = [certificateChainEntities.leaf.b64Certificate];
  const trustedCertificates = [
    certificateChainEntities.intermediate.pemCertificate,
    certificateChainEntities.root.pemCertificate,
  ];

  return {
    authorizationRequestPrivateKeyJwk, authorizationRequestPublicKeyJwk,
    signAuthorizationRequestZcap,
    certificateChainEntities, x5c, trustedCertificates
  };
}

export async function createIssuerConfig({
  capabilityAgent, ipAllowList, meterId, zcaps, configOptions,
  statusListOptions, oauth2 = false
} = {}) {
  const url = `${mockData.baseUrl}/issuers`;
  // issuer-specific options
  configOptions = configOptions ?? {
    issueOptions: {
      suiteName: 'Ed25519Signature2020'
    },
    statusListOptions
  };
  return createConfig({
    serviceType: 'vc-issuer',
    url, capabilityAgent, ipAllowList, meterId, zcaps, configOptions, oauth2
  });
}

export async function createMeter({capabilityAgent, serviceType} = {}) {
  // create signer using the application's capability invocation key
  const {keys: {capabilityInvocationKey}} = getAppIdentity();

  const zcapClient = new ZcapClient({
    agent: httpsAgent,
    invocationSigner: capabilityInvocationKey.signer(),
    SuiteClass: Ed25519Signature2020
  });

  // create a meter
  const meterService = `${bedrock.config.server.baseUri}/meters`;
  let meter = {
    controller: capabilityAgent.id,
    product: {
      // mock ID for service type
      id: mockData.productIdMap.get(serviceType)
    }
  };
  ({data: {meter}} = await zcapClient.write({url: meterService, json: meter}));

  // return full meter ID
  const {id} = meter;
  return {id: `${meterService}/${id}`};
}

export async function createVerifierConfig({
  capabilityAgent, ipAllowList, meterId, zcaps, configOptions, oauth2 = false
} = {}) {
  const url = `${mockData.baseUrl}/verifiers`;
  return createConfig({
    serviceType: 'vc-verifier',
    url, capabilityAgent, ipAllowList, meterId, zcaps, configOptions, oauth2
  });
}

export async function generateKeyPair({algorithm = 'EdDSA'} = {}) {
  // generate keypair for AS
  const keyPair = await _generateKeyPair(algorithm, {extractable: true});
  const [privateKeyJwk, publicKeyJwk] = await Promise.all([
    exportJWK(keyPair.privateKey),
    exportJWK(keyPair.publicKey),
  ]);
  return {privateKeyJwk, publicKeyJwk};
}

export async function getConfig({id, capabilityAgent, accessToken}) {
  if(accessToken) {
    // do OAuth2
    const {data} = await httpClient.get(id, {
      agent: httpsAgent,
      headers: {
        authorization: `Bearer ${accessToken}`
      }
    });
    return data;
  }
  if(!capabilityAgent) {
    throw new Error('Either "capabilityAgent" or "accessToken" is required.');
  }
  // do zcap
  const zcapClient = createZcapClient({capabilityAgent});
  const {data} = await zcapClient.read({url: id});
  return data;
}

export async function getOAuth2AccessToken({
  configId, action, target, exp, iss, nbf, typ = 'at+jwt'
}) {
  const scope = `${action}:${target}`;
  const builder = new SignJWT({scope})
    .setProtectedHeader({alg: 'EdDSA', typ})
    .setIssuer(iss ?? mockData.oauth2Config.issuer)
    .setAudience(configId);
  if(exp !== undefined) {
    builder.setExpirationTime(exp);
  } else {
    // default to 5 minute expiration time
    builder.setExpirationTime('5m');
  }
  if(nbf !== undefined) {
    builder.setNotBefore(nbf);
  }
  const key = await importJWK({...mockData.ed25519KeyPair, alg: 'EdDSA'});
  return builder.sign(key);
}

export async function createDidAuthnVP({
  domain, challenge, verifiableCredential, did, signer,
  createDidProofSignerOptions
}) {
  if(!(did && signer)) {
    ({did, signer} = await createDidProofSigner(createDidProofSignerOptions));
  }
  const presentation = createPresentation({holder: did});
  if(verifiableCredential) {
    // use v2 context if VC is v2; `verifiableCredential` may be an array
    const [firstCredential] = [].concat(verifiableCredential);
    if(firstCredential['@context'].includes(
      'https://www.w3.org/ns/credentials/v2')) {
      presentation['@context'][0] = 'https://www.w3.org/ns/credentials/v2';
    }
    presentation.verifiableCredential = verifiableCredential;
  }
  // FIXME: add `envelope` (vc-jwt) option
  const suite = signer.algorithm === 'Ed25519' ?
    new Ed25519Signature2020({signer}) :
    new DataIntegrityProof({
      signer, cryptosuite: ecdsaRdfc2019Cryptosuite
    });
  const verifiablePresentation = await signPresentation({
    suite,
    presentation, domain, challenge,
    documentLoader
  });
  return {verifiablePresentation, did};
}

export async function createDidProofSigner({
  didMethod = 'key', algorithm = 'Ed25519'
} = {}) {
  let verificationKeyPair;
  if(algorithm.startsWith('P-')) {
    verificationKeyPair = await EcdsaMultikey.generate({curve: algorithm});
  } else {
    verificationKeyPair = await Ed25519Multikey.generate();
  }
  let {didDocument} = await didKeyDriver.fromKeyPair({verificationKeyPair});
  const {id: did} = didDocument;
  verificationKeyPair.id = didDocument.verificationMethod[0].id;
  verificationKeyPair.controller = did;
  const signer = verificationKeyPair.signer();
  signer.algorithm = algorithm;
  if(didMethod === 'jwk') {
    let jwk;
    if(algorithm.startsWith('P-')) {
      jwk = await EcdsaMultikey.toJwk({keyPair: verificationKeyPair});
    } else {
      jwk = await Ed25519Multikey.toJwk({keyPair: verificationKeyPair});
    }
    ({didDocument} = await didJwkDriver.fromJwk({jwk}));
    signer.id = didDocument.verificationMethod[0].id;
  }
  return {did: didDocument.id, signer};
}

export async function createExchange({
  url, capabilityAgent, capability, exchange
}) {
  const zcapClient = createZcapClient({capabilityAgent});
  const response = await zcapClient.write({url, json: exchange, capability});
  const exchangeId = response.headers.get('location');
  return {id: exchangeId};
}

export async function getExchange({id, capabilityAgent, accessToken} = {}) {
  if(accessToken) {
    // do OAuth2
    const {data} = await httpClient.get(id, {
      agent: httpsAgent,
      headers: {
        authorization: `Bearer ${accessToken}`
      }
    });
    return data;
  }
  if(!capabilityAgent) {
    throw new Error('Either "capabilityAgent" or "accessToken" is required.');
  }
  // do zcap
  const zcapClient = createZcapClient({capabilityAgent});
  // assume root zcap for associated workflow
  const workflowId = id.slice(0, id.lastIndexOf('/exchanges/'));
  const capability = `urn:zcap:root:${encodeURIComponent(workflowId)}`;
  const {data} = await zcapClient.read({url: id, capability});
  return data;
}

export async function createEdv({
  capabilityAgent, keystoreAgent, keyAgreementKey, hmac, meterId
}) {
  if(!meterId) {
    // create a meter for the keystore
    ({id: meterId} = await createMeter({
      capabilityAgent, serviceType: 'edv'
    }));
  }

  if(!(keyAgreementKey && hmac) && keystoreAgent) {
    // create KAK and HMAC keys for edv config
    ([keyAgreementKey, hmac] = await Promise.all([
      keystoreAgent.generateKey({type: 'keyAgreement'}),
      keystoreAgent.generateKey({type: 'hmac'})
    ]));
  }

  // create edv
  const newEdvConfig = {
    sequence: 0,
    controller: capabilityAgent.id,
    keyAgreementKey: {id: keyAgreementKey.id, type: keyAgreementKey.type},
    hmac: {id: hmac.id, type: hmac.type},
    meterId
  };

  const edvConfig = await EdvClient.createEdv({
    config: newEdvConfig,
    httpsAgent,
    invocationSigner: capabilityAgent.getSigner(),
    url: edvBaseUrl
  });

  const edvClient = new EdvClient({
    id: edvConfig.id,
    keyResolver,
    keyAgreementKey,
    hmac,
    httpsAgent
  });

  return {edvClient, edvConfig, hmac, keyAgreementKey};
}

export async function createKeystore({
  capabilityAgent, ipAllowList, meterId,
  kmsModule = 'ssm-v1'
}) {
  if(!meterId) {
    // create a meter for the keystore
    ({id: meterId} = await createMeter(
      {capabilityAgent, serviceType: 'webkms'}));
  }

  // create keystore
  const config = {
    sequence: 0,
    controller: capabilityAgent.id,
    meterId,
    kmsModule
  };
  if(ipAllowList) {
    config.ipAllowList = ipAllowList;
  }

  return KmsClient.createKeystore({
    url: `${kmsBaseUrl}/keystores`,
    config,
    invocationSigner: capabilityAgent.getSigner(),
    httpsAgent
  });
}

export async function createKeystoreAgent({capabilityAgent, ipAllowList}) {
  let err;
  let keystore;
  try {
    keystore = await createKeystore({capabilityAgent, ipAllowList});
  } catch(e) {
    err = e;
  }
  assertNoError(err);

  // create kmsClient only required because we need to use httpsAgent
  // that accepts self-signed certs used in test suite
  const kmsClient = new KmsClient({httpsAgent});
  const keystoreAgent = new KeystoreAgent({
    capabilityAgent,
    keystoreId: keystore.id,
    kmsClient
  });

  return keystoreAgent;
}

export function createZcapClient({
  capabilityAgent, delegationSigner, invocationSigner
}) {
  const signer = capabilityAgent && capabilityAgent.getSigner();
  return new ZcapClient({
    agent: httpsAgent,
    invocationSigner: invocationSigner || signer,
    delegationSigner: delegationSigner || signer,
    SuiteClass: Ed25519Signature2020
  });
}

export async function delegate({
  capability, controller, invocationTarget, expires, allowedActions,
  delegator
}) {
  const zcapClient = createZcapClient({capabilityAgent: delegator});
  expires = expires || (capability && capability.expires) ||
    new Date(Date.now() + FIVE_MINUTES).toISOString().slice(0, -5) + 'Z';
  return zcapClient.delegate({
    capability, controller, expires, invocationTarget, allowedActions
  });
}

export async function envelopePresentation({
  verifiablePresentation, challenge, domain, signer, options = {}
} = {}) {
  /* Example:
  {
    "alg": <signer.algorithm>,
    "kid": <signer.id>
  }.
  {
    "iss": <verifiablePresentation.holder>,
    "aud": <verifiablePresentation.domain>,
    "nonce": <verifiablePresentation.nonce>,
    "jti": <verifiablePresentation.id>
    "nbf": <verifiablePresentation.[validFrom]>
    "exp": <verifiablePresentation.[validUntil]>
    "vp": <verifiablePresentation>
  }
  */
  const {id, holder, validFrom, validUntil} = verifiablePresentation;

  const payload = {
    iss: holder?.id ?? holder,
    aud: domain,
    nonce: challenge
  };

  if(id !== undefined) {
    payload.jti = id;
  }

  let nbf = validFrom;
  if(nbf !== undefined) {
    nbf = Date.parse(nbf);
    if(!isNaN(nbf)) {
      payload.nbf = Math.floor(nbf / 1000);
    }
  }

  let exp = validUntil;
  if(exp !== undefined) {
    exp = Date.parse(exp);
    if(!isNaN(exp)) {
      payload.exp = Math.floor(exp / 1000);
    }
  }

  payload.vp = verifiablePresentation;

  const {id: kid} = signer;
  const alg = options.alg ?? _curveToAlg(signer.algorithm);
  const protectedHeader = {alg, kid};

  const jwt = await _signJWT({payload, protectedHeader, signer});
  return {
    envelopedPresentation: {
      '@context': VC_CONTEXT_2,
      id: `data:application/jwt,${jwt}`,
      type: 'EnvelopedVerifiablePresentation'
    },
    jwt
  };
}

export function generateRandom() {
  // 128-bit random number, base58 multibase + multihash encoded
  return generateId({
    bitLength: 128,
    encoding: 'base58',
    multibase: true,
    multihash: true
  });
}

export async function getCredentialStatus({verifiableCredential}) {
  // get SLC for the VC
  const {credentialStatus} = verifiableCredential;
  if(Array.isArray(credentialStatus)) {
    throw new Error('Multiple credential statuses not supported.');
  }
  let slcUrl;
  let statusListIndexProperty;
  if(credentialStatus.type === 'RevocationList2020Status') {
    slcUrl = credentialStatus.revocationListCredential;
    statusListIndexProperty = 'revocationListIndex';
  } else {
    slcUrl = credentialStatus.statusListCredential;
    statusListIndexProperty = 'statusListIndex';
  }
  if(!slcUrl) {
    throw new Error('Status list credential missing from credential status.');
  }
  const {data: slc} = await httpClient.get(slcUrl, {agent: httpsAgent});

  const {encodedList} = slc.credentialSubject;
  const list = await decodeList({encodedList});
  const statusListIndex = parseInt(
    credentialStatus[statusListIndexProperty], 10);
  const status = list.getStatus(statusListIndex);
  return {status, statusListCredential: slcUrl};
}

export async function provisionDependencies({
  issuerOptions, verifierOptions
} = {}) {
  const secret = '53ad64ce-8e1d-11ec-bb12-10bf48838a41';
  const handle = 'test';
  const capabilityAgent = await CapabilityAgent.fromSecret({secret, handle});

  // create keystore for capability agent
  const keystoreAgent = await createKeystoreAgent({capabilityAgent});

  // FIXME: a verifier instance isn't necessary for every exchange, but this
  // method provisions a verifier anyway; this could be parameterized later to
  // better test when this is needed and when it isn't
  const [
    {
      issuerConfig,
      workflowIssueZcap,
      workflowCredentialStatusZcap
    },
    {
      verifierConfig,
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap,
      mdocCaStoreId,
      mdocCertChain,
      // deprecated
      mdlCaStoreId,
      mdlCertChain
    }
  ] = await Promise.all([
    provisionIssuer({capabilityAgent, keystoreAgent, issuerOptions}),
    provisionVerifier({capabilityAgent, keystoreAgent, verifierOptions})
  ]);

  return {
    capabilityAgent,
    issuerConfig, workflowIssueZcap, workflowCredentialStatusZcap,
    verifierConfig, workflowCreateChallengeZcap,
    workflowVerifyPresentationZcap,
    mdocCaStoreId,
    mdocCertChain,
    // deprecated
    mdlCaStoreId,
    mdlCertChain
  };
}

export async function provisionIssuer({
  capabilityAgent, keystoreAgent, issuerOptions = {}
}) {
  // get service agent to delegate to
  const issuerServiceAgentUrl =
    `${mockData.baseUrl}/service-agents/${encodeURIComponent('vc-issuer')}`;
  const {data: issuerServiceAgent} = await httpClient.get(
    issuerServiceAgentUrl, {agent});

  const zcaps = {};
  const {keystoreId} = keystoreAgent;
  const keystoreRootZcap = createRootZcap({url: keystoreId});

  // generate asymmetric key(s) for issuance
  let assertionMethodKey;
  const {issueOptions} = issuerOptions;
  if(!issueOptions) {
    // generate key for signing VCs (make it a did:key DID for simplicity)
    assertionMethodKey = await keystoreAgent.generateKey({
      type: 'asymmetric',
      publicAliasTemplate: 'did:key:{publicKeyMultibase}#{publicKeyMultibase}'
    });
    // delegate assertion method key to issuer service agent
    zcaps.assertionMethod = await delegate({
      capability: keystoreRootZcap,
      controller: issuerServiceAgent.id,
      invocationTarget: assertionMethodKey.kmsId,
      delegator: capabilityAgent
    });
  } else {
    const {did, cryptosuites = [], envelope} = issueOptions;
    const suites = cryptosuites.slice();
    if(envelope) {
      suites.push(envelope);
    }
    if(suites.length > 0) {
      // auto-generate DID using `did:key` if no `did` given
      const publicAliasTemplate = did ?
        `${did}#{publicKeyMultibase}` :
        'did:key:{publicKeyMultibase}#{publicKeyMultibase}';

      // generate an assertion method key for each cryptosuite and / or envelope
      for(const suite of suites) {
        const {algorithm} = suite;
        if(suite.assertionMethodKey) {
          // key already set
          continue;
        }
        suite.assertionMethodKey = await generateAsymmetricKey({
          keystoreAgent, algorithm, publicAliasTemplate
        });
        // use any assertion method key
        assertionMethodKey = suite.assertionMethodKey;
      }

      // delegate zcaps for each cryptosuite
      await delegateAssertionMethodZcaps({
        envelope, cryptosuites, serviceAgent: issuerServiceAgent,
        capabilityAgent, zcaps
      });
    }
  }

  // create EDV for storage (creating hmac and kak in the process)
  const {
    edvConfig,
    hmac,
    keyAgreementKey
  } = await createEdv({capabilityAgent, keystoreAgent});

  // delegate edv, hmac, and key agreement key zcaps to service agent
  const {id: edvId} = edvConfig;
  zcaps.edv = await delegate({
    controller: issuerServiceAgent.id,
    delegator: capabilityAgent,
    invocationTarget: edvId
  });
  zcaps.hmac = await delegate({
    capability: keystoreRootZcap,
    controller: issuerServiceAgent.id,
    invocationTarget: hmac.id,
    delegator: capabilityAgent
  });
  zcaps.keyAgreementKey = await delegate({
    capability: keystoreRootZcap,
    controller: issuerServiceAgent.id,
    invocationTarget: keyAgreementKey.kmsId,
    delegator: capabilityAgent
  });

  // generate config options based on issue options
  let configOptions;
  if(issueOptions) {
    const keyDescription = await assertionMethodKey.getKeyDescription();
    const keyController = keyDescription.id.startsWith('did:key:') ?
      keyDescription.id.slice(0, keyDescription.id.indexOf('#')) :
      keyDescription.controller;
    const {issuer, cryptosuites, envelope} = issueOptions;
    configOptions = {
      issueOptions: {
        issuer: issuer ?? keyController
      }
    };
    if(cryptosuites) {
      configOptions.issueOptions.cryptosuites = cryptosuites.map(suite => {
        const {name, options, zcapReferenceIds} = suite;
        const cryptosuite = {name, zcapReferenceIds};
        if(options) {
          cryptosuite.options = options;
        }
        return cryptosuite;
      });
    }
    if(envelope) {
      configOptions.issueOptions.envelope = {
        // `format` deprecated; use `mediaType` instead
        format: envelope.format,
        mediaType: envelope.mediaType,
        options: envelope.options,
        zcapReferenceIds: envelope.zcapReferenceIds
      };
    }
  }

  // create issuer instance w/ oauth2-based authz
  const issuerConfig = await createIssuerConfig(
    {capabilityAgent, zcaps, oauth2: true, configOptions});
  const {id: issuerId} = issuerConfig;
  const issuerRootZcap = createRootZcap({url: issuerId});

  // insert examples context
  const examplesContextId = 'https://www.w3.org/2018/credentials/examples/v1';
  const {examplesContext} = mockData;
  const client = createZcapClient({capabilityAgent});
  const url = `${issuerId}/contexts`;
  await client.write({
    url, json: {id: examplesContextId, context: examplesContext},
    capability: issuerRootZcap
  });

  // insert prc context
  const prcContextId = 'https://w3id.org/citizenship/v1';
  const {prcCredentialContext} = mockData;
  await client.write({
    url, json: {id: prcContextId, context: prcCredentialContext},
    capability: issuerRootZcap
  });

  // delegate issuer root zcap to workflow service
  const workflowServiceAgentUrl =
    `${mockData.baseUrl}/service-agents/${encodeURIComponent('vc-workflow')}`;
  const {data: workflowServiceAgent} = await httpClient.get(
    workflowServiceAgentUrl, {agent});

  // zcap to issue a credential
  const workflowIssueZcap = await delegate({
    capability: issuerRootZcap,
    controller: workflowServiceAgent.id,
    invocationTarget: `${issuerId}/credentials/issue`,
    delegator: capabilityAgent
  });

  // zcap to set the status of a credential
  const workflowCredentialStatusZcap = await delegate({
    capability: issuerRootZcap,
    controller: workflowServiceAgent.id,
    invocationTarget: `${issuerId}/credentials/status`,
    delegator: capabilityAgent
  });

  return {issuerConfig, workflowIssueZcap, workflowCredentialStatusZcap};
}

export async function provisionVerifier({
  capabilityAgent, keystoreAgent, verifierOptions
}) {
  // create EDV for storage (creating hmac and kak in the process)
  const {
    edvConfig,
    hmac,
    keyAgreementKey
  } = await createEdv({capabilityAgent, keystoreAgent});

  // get service agent to delegate to
  const veriferServiceAgentUrl =
    `${mockData.baseUrl}/service-agents/${encodeURIComponent('vc-verifier')}`;
  const {data: veriferServiceAgent} = await httpClient.get(
    veriferServiceAgentUrl, {agent});

  // delegate edv, hmac, and key agreement key zcaps to service agent
  const {id: edvId} = edvConfig;
  const zcaps = {};
  zcaps.edv = await delegate({
    controller: veriferServiceAgent.id,
    delegator: capabilityAgent,
    invocationTarget: edvId
  });
  const {keystoreId} = keystoreAgent;
  zcaps.hmac = await delegate({
    capability: `urn:zcap:root:${encodeURIComponent(keystoreId)}`,
    controller: veriferServiceAgent.id,
    invocationTarget: hmac.id,
    delegator: capabilityAgent
  });
  zcaps.keyAgreementKey = await delegate({
    capability: `urn:zcap:root:${encodeURIComponent(keystoreId)}`,
    controller: veriferServiceAgent.id,
    invocationTarget: keyAgreementKey.kmsId,
    delegator: capabilityAgent
  });

  const mdocCaStoreId = verifierOptions?.verifyOptions?.mdoc?.caStores?.[0] ??
    // deprecated
    verifierOptions?.verifyOptions?.mdl?.caStores?.[0];

  // create verifer instance w/ oauth2-based authz
  const verifierConfig = await createVerifierConfig(
    {capabilityAgent, zcaps, configOptions: verifierOptions, oauth2: true});
  const {id: verifierId} = verifierConfig;
  const verifierRootZcap = `urn:zcap:root:${encodeURIComponent(verifierId)}`;

  let mdocCertChain;
  if(mdocCaStoreId) {
    // create a certificate chain that ends in the MDL issuer (leaf)
    mdocCertChain = await generateCertificateChain();

    // add mDL CA store with intermediate certificate
    {
      const client = createZcapClient({capabilityAgent});
      const url = `${verifierConfig.id}/mdoc/ca-stores`;
      const trustedCertificates = [mdocCertChain.intermediate.pemCertificate];
      await client.write({
        url, json: {id: mdocCaStoreId, trustedCertificates},
        capability: verifierRootZcap
      });
    }
  }

  // delegate verifier root zcap to workflow service
  const workflowServiceAgentUrl =
    `${mockData.baseUrl}/service-agents/${encodeURIComponent('vc-workflow')}`;
  const {data: workflowServiceAgent} = await httpClient.get(
    workflowServiceAgentUrl, {agent});

  // zcap to create a challenge
  const workflowCreateChallengeZcap = await delegate({
    capability: verifierRootZcap,
    controller: workflowServiceAgent.id,
    invocationTarget: `${verifierId}/challenges`,
    delegator: capabilityAgent
  });

  // zcap to verify a presentation
  const workflowVerifyPresentationZcap = await delegate({
    capability: verifierRootZcap,
    controller: workflowServiceAgent.id,
    invocationTarget: `${verifierId}/presentations/verify`,
    delegator: capabilityAgent
  });

  return {
    verifierConfig,
    workflowCreateChallengeZcap,
    workflowVerifyPresentationZcap,
    mdocCaStoreId,
    mdocCertChain,
    // deprecated
    mdlCaStoreId: mdocCaStoreId,
    mdlCertChain: mdocCertChain
  };
}

export async function revokeDelegatedCapability({
  serviceObjectId, capabilityToRevoke, invocationSigner
}) {
  const url = `${serviceObjectId}/zcaps/revocations/` +
    encodeURIComponent(capabilityToRevoke.id);
  const zcapClient = createZcapClient({invocationSigner});
  return zcapClient.write({url, json: capabilityToRevoke});
}

export async function unenvelopeCredential({
  envelopedCredential, format
} = {}) {
  const result = _getEnvelope({envelope: envelopedCredential, format});

  // only supported format is VC-JWT at this time
  const credential = vcjwt.decodeVCJWTCredential({jwt: result.envelope});
  return {credential, ...result};
}

async function keyResolver({id}) {
  // support DID-based keys only
  if(id.startsWith('did:')) {
    return didIo.get({url: id});
  }
  // support HTTP-based keys; currently a requirement for WebKMS
  const {data} = await httpClient.get(id, {agent: httpsAgent});
  return data;
}

function createRootZcap({url}) {
  return `urn:zcap:root:${encodeURIComponent(url)}`;
}

async function delegateAssertionMethodZcaps({
  envelope, cryptosuites = [], serviceAgent,
  capabilityAgent, zcaps = {}
} = {}) {
  // can treat any envelope input as a cryptosuite here
  const suites = (cryptosuites || []).slice();
  if(envelope) {
    suites.push(envelope);
  }

  // delegate any assertion method keys not yet delegated
  for(const suite of suites) {
    // only delegate zcap once as the service agent is always the same
    let referenceId = suite.zcapReferenceIds?.assertionMethod;
    if(!referenceId) {
      const {assertionMethodKey} = suite;
      const zcap = await delegate({
        capability: createRootZcap({
          url: parseKeystoreId(assertionMethodKey.kmsId)
        }),
        controller: serviceAgent.id,
        invocationTarget: assertionMethodKey.kmsId,
        delegator: capabilityAgent
      });
      referenceId = zcap.id;
      suite.zcaps = suite.zcaps ?? {};
      suite.zcaps[referenceId] = zcap;
      suite.zcapReferenceIds = suite.zcapReferenceIds ?? {};
      suite.zcapReferenceIds.assertionMethod = referenceId;
    }
    zcaps[referenceId] = suite.zcaps[referenceId];
  }
  return zcaps;
}

async function generateAsymmetricKey({
  keystoreAgent, algorithm, publicAliasTemplate
}) {
  if(['P-256', 'P-384', 'Bls12381G2'].includes(algorithm)) {
    return _generateMultikey({
      keystoreAgent,
      type: `urn:webkms:multikey:${algorithm}`,
      publicAliasTemplate
    });
  }
  return keystoreAgent.generateKey({
    type: 'asymmetric',
    publicAliasTemplate
  });
}

function parseKeystoreId(keyId) {
  // key ID format: <baseUrl>/<keystores-path>/<keystore-id>/keys/<key-id>
  const idx = keyId.lastIndexOf('/keys/');
  if(idx === -1) {
    throw new Error(`Invalid key ID "${keyId}".`);
  }
  return keyId.slice(0, idx);
}

async function _generateMultikey({
  keystoreAgent, type, publicAliasTemplate
}) {
  const {capabilityAgent, kmsClient} = keystoreAgent;
  const invocationSigner = capabilityAgent.getSigner();
  const {keyId, keyDescription} = await kmsClient.generateKey({
    type,
    suiteContextUrl: 'https://w3id.org/security/multikey/v1',
    invocationSigner,
    publicAliasTemplate
  });
  const {id} = keyDescription;
  ({type} = keyDescription);
  return new AsymmetricKey({
    id, kmsId: keyId, type, invocationSigner, kmsClient, keyDescription
  });
}

function _getEnvelope({envelope, format}) {
  const isString = typeof envelope === 'string';
  if(isString) {
    // supported formats
    if(JWT_FORMAT_ALIASES.has(format)) {
      format = 'application/jwt';
    }
  } else {
    const {id} = envelope;
    if(id?.startsWith('data:application/jwt,')) {
      format = 'application/jwt';
      envelope = id.slice('data:application/jwt,'.length);
    }
  }

  if(format === 'application/jwt' && envelope !== undefined) {
    return {envelope, format};
  }

  throw new BedrockError(
    `Unsupported credential or presentation envelope format "${format}".`, {
      name: 'NotSupportedError',
      details: {httpStatusCode: 400, public: true}
    });
}

function _removeVprGroups({vpr}) {
  vpr = structuredClone(vpr);
  const queries = Array.isArray(vpr.query) ? vpr.query : [vpr.query];
  for(const query of queries) {
    if(query.group !== undefined) {
      delete query.group;
    }
  }
  return vpr;
}

async function _signJWT({payload, protectedHeader, signer} = {}) {
  // encode payload and protected header
  const b64Payload = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const b64ProtectedHeader = Buffer.from(
    JSON.stringify(protectedHeader)).toString('base64url');
  payload = TEXT_ENCODER.encode(b64Payload);
  protectedHeader = TEXT_ENCODER.encode(b64ProtectedHeader);

  // concatenate
  const data = new Uint8Array(
    protectedHeader.length + ENCODED_PERIOD.length + payload.length);
  data.set(protectedHeader);
  data.set(ENCODED_PERIOD, protectedHeader.length);
  data.set(payload, protectedHeader.length + ENCODED_PERIOD.length);

  // sign
  const signature = await signer.sign({data});

  // create JWS
  const jws = {
    signature: Buffer.from(signature).toString('base64url'),
    payload: b64Payload,
    protected: b64ProtectedHeader
  };

  // create compact JWT
  return `${jws.protected}.${jws.payload}.${jws.signature}`;
}

function _curveToAlg(crv) {
  if(crv === 'Ed25519' || crv === 'Ed448') {
    return 'EdDSA';
  }
  if(crv?.startsWith('P-')) {
    return `ES${crv.slice(2)}`;
  }
  if(crv === 'secp256k1') {
    return 'ES256K';
  }
  return crv;
}

function _getCredentialConfigurationId({format, credential_definition}) {
  let types = (credential_definition.type ?? credential_definition.types);
  if(types.length > 1) {
    types = types.filter(t => t !== 'VerifiableCredential');
  }
  return types.join('_') + '_' + format;
}
