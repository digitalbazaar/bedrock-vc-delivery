/*!
 * Copyright (c) 2022-2026 Digital Bazaar, Inc.
 */
import * as helpers from './helpers.js';
import * as vc from '@digitalbazaar/vc';
import {agent} from '@bedrock/https-agent';
import {documentLoader as brDocLoader} from '@bedrock/jsonld-document-loader';
import {compile} from '@bedrock/validation';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {
  Ed25519VerificationKey2020
} from '@digitalbazaar/ed25519-verification-key-2020';
import express from 'express';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs';
import {httpClient} from '@digitalbazaar/http-client';
import https from 'node:https';
import {mockData} from './mock.data.js';
import path from 'node:path';
import {randomUUID as uuid} from 'node:crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const VC_V2_CONTEXT_URL = 'https://www.w3.org/ns/credentials/v2';

const {
  baseUrl,
  didAuthnCredentialTemplate,
  statusBitZeroVerificationResultSchema,
  checksIncludeStatusVerificationResultSchema,
  presenterIsSubjectVerificationResultSchema
} = mockData;

const encodedList100KWith50KthRevoked =
  'uH4sIAAAAAAAAA-3OMQ0AAAgDsElHOh72EJJWQRMAAAAAAIDWXAcAAAAAAIDHFvRitn7UMAAA';
const key = fs.readFileSync(__dirname + '/key.pem');
const cert = fs.readFileSync(__dirname + '/cert.pem');

let slcRevocation;
let unsignedCredentialWithRevokedIndex;
let unsignedCredentialWithUnrevokedIndex;

// load docs from test server (e.g., load SL VCs)
let testServerBaseUrl;
async function _documentLoader(url) {
  if(url.startsWith(testServerBaseUrl)) {
    const response = await httpClient.get(url, {agent});
    return {
      contextUrl: null,
      documentUrl: url,
      document: response.data
    };
  }
  return brDocLoader(url);
}

function _startServer({app}) {
  return new Promise(resolve => {
    const server = https.createServer({key, cert}, app);
    server.listen(() => {
      const {port} = server.address();
      const BASE_URL = `https://localhost:${port}`;
      testServerBaseUrl = BASE_URL;

      // SLC with statusPurpose `revocation`
      slcRevocation = {
        '@context': [
          VC_V2_CONTEXT_URL
        ],
        id: `${BASE_URL}/status/748a7d8e-9111-11ec-a934-10bf48838a41`,
        issuer: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
        validFrom: '2022-01-10T04:24:12.164Z',
        type: ['VerifiableCredential', 'BitstringStatusListCredential'],
        credentialSubject: {
          id: `${BASE_URL}/status/748a7d8e-9111-11ec-a934-10bf48838a41#list`,
          type: 'BitstringStatusList',
          statusPurpose: 'revocation',
          encodedList: encodedList100KWith50KthRevoked
        }
      };

      // unsigned VC with "credentialStatus.statusPurpose" `revocation`
      unsignedCredentialWithRevokedIndex = {
        '@context': [
          VC_V2_CONTEXT_URL,
          'https://w3id.org/security/suites/ed25519-2020/v1'
        ],
        id: 'urn:uuid:a0418a78-7924-11ea-8a23-10bf48838a41',
        type: ['VerifiableCredential', 'example:TestCredential'],
        credentialSubject: {
          id: 'urn:uuid:4886029a-7925-11ea-9274-10bf48838a41',
          'example:test': 'foo'
        },
        credentialStatus: {
          id: `${BASE_URL}/status/748a7d8e-9111-11ec-a934-10bf48838a41#50000`,
          type: 'BitstringStatusListEntry',
          statusPurpose: 'revocation',
          statusListIndex: '50000',
          statusListCredential: slcRevocation.id
        },
        issuer: slcRevocation.issuer,
      };

      // unsigned VC with "credentialStatus.statusPurpose" `revocation`
      unsignedCredentialWithUnrevokedIndex = {
        '@context': [
          VC_V2_CONTEXT_URL,
          'https://w3id.org/security/suites/ed25519-2020/v1'
        ],
        id: 'urn:uuid:a0418a78-7924-11ea-8a23-10bf48838a41',
        type: ['VerifiableCredential', 'example:TestCredential'],
        credentialSubject: {
          id: 'urn:uuid:4886029a-7925-11ea-9274-10bf48838a41',
          'example:test': 'foo'
        },
        credentialStatus: {
          id: `${BASE_URL}/status/748a7d8e-9111-11ec-a934-10bf48838a41#67342`,
          type: 'BitstringStatusListEntry',
          statusPurpose: 'revocation',
          statusListIndex: '67342',
          statusListCredential: slcRevocation.id
        },
        issuer: slcRevocation.issuer,
      };

      return resolve(server);
    });
  });
}

const app = express();
app.use(express.json());

// mount the test routes
app.get('/status/748a7d8e-9111-11ec-a934-10bf48838a41',
  // eslint-disable-next-line no-unused-vars
  (req, res, next) => {
    // responds with a valid SLC
    res.json(slcRevocation);
  });
let server;
before(async () => {
  server = await _startServer({app});
});
after(async () => {
  server.close();
});

describe('exchange with `verifyPresentationOptions` and ' +
  'no schema enforcing status checks', () => {
  let capabilityAgent;

  // provision a VC to use in the workflow below
  let vcUnrevoked;
  let vcRevoked;
  let did;
  let signer;
  let keyData;
  let keyPair;
  let suite;

  // provision workflow that will require the provisioned VC above
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    keyData = {
      id: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv#' +
        'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      controller: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      type: 'Ed25519VerificationKey2020',
      publicKeyMultibase: 'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      privateKeyMultibase: 'zrv2rP9yjtz3YwCas9m6hnoPxmoqZV72xbCEuomXi4wwSS' +
        '4ShekesADYiAMHoxoqfyBDKQowGMvYx9rp6QGJ7Qbk7Y4'
    };
    keyPair = await Ed25519VerificationKey2020.from(keyData);
    suite = new Ed25519Signature2020({key: keyPair});

    ({did, signer} = await helpers.createDidProofSigner());

    const deps = await helpers.provisionDependencies();
    const {
      workflowIssueZcap,
      workflowCredentialStatusZcap,
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      issue: workflowIssueZcap,
      credentialStatus: workflowCredentialStatusZcap,
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    const credentialTemplates = [{
      type: 'jsonata',
      template: didAuthnCredentialTemplate
    }];

    // require semantically-named workflow steps
    const steps = {
      // DID Authn step, additionally require VC that was issued from
      // workflow 1
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: [{
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          }, {
            type: 'QueryByExample',
            credentialQuery: [{
              reason: 'We require a verifiable credential to pass this test',
              example: {
                '@context': [
                  'https://www.w3.org/ns/credentials/v2'
                ],
              }
            }]
          }],
          domain: baseUrl
        },
        verifyPresentationOptions: {
          checks: {
            credentialStatus: true
          }
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, credentialTemplates, steps, initialStep,
      oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;

    slcRevocation = await vc.issue({
      credential: slcRevocation,
      documentLoader: _documentLoader,
      suite
    });
    vcUnrevoked = await vc.issue({
      credential: unsignedCredentialWithUnrevokedIndex,
      documentLoader: _documentLoader,
      suite
    });
    vcRevoked = await vc.issue({
      credential: unsignedCredentialWithRevokedIndex,
      documentLoader: _documentLoader,
      suite
    });
  });

  it('should pass with an unrevoked credential', async () => {
    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcUnrevoked
    });

    // post VP to get VP in response
    const response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    should.exist(response?.data?.verifiablePresentation);
    // ensure DID in VC matches `did`
    const {verifiablePresentation: vp} = response.data;
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);

    // exchange should be complete and contain the VP and original VC
    {
      const {exchange} = await helpers.getExchange(
        {id: exchangeId, capabilityAgent});
      should.exist(exchange?.state);
      exchange.state.should.equal('complete');
      should.exist(exchange?.variables?.results?.didAuthn);
      should.exist(
        exchange?.variables?.results?.didAuthn?.verifiablePresentation);
      exchange?.variables?.results?.didAuthn.did.should.equal(did);
      exchange.variables.results.didAuthn.verifiablePresentation
        .should.deep.equal(verifiablePresentation);
      should.exist(
        exchange.variables.results.didAuthn.verifyPresentationResults);
      exchange.variables.results.didAuthn.verifyPresentationResults.verified
        .should.equal(true);
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.should.be.an('object');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.presentation.verified.should.equal(true);
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials.should.be.an('array');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].verified.should.equal(true);
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.should.be.an('object');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.credentialStatus
        .should.be.an('array');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.credentialStatus[0]
        .verified.should.equal(true);
      // status value of `false` means NOT revoked
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.credentialStatus[0]
        .value.should.equal(false);
    }
  });
  it('should pass with a revoked credential', async () => {
    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcRevoked
    });

    // post VP to get VP in response
    const response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    should.exist(response?.data?.verifiablePresentation);
    // ensure DID in VC matches `did`
    const {verifiablePresentation: vp} = response.data;
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);

    // exchange should be complete and contain the VP and original VC
    {
      const {exchange} = await helpers.getExchange(
        {id: exchangeId, capabilityAgent});
      should.exist(exchange?.state);
      exchange.state.should.equal('complete');
      should.exist(exchange?.variables?.results?.didAuthn);
      should.exist(
        exchange?.variables?.results?.didAuthn?.verifiablePresentation);
      exchange?.variables?.results?.didAuthn.did.should.equal(did);
      exchange.variables.results.didAuthn.verifiablePresentation
        .should.deep.equal(verifiablePresentation);
      should.exist(
        exchange.variables.results.didAuthn.verifyPresentationResults);
      exchange.variables.results.didAuthn.verifyPresentationResults.verified
        .should.equal(true);
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.should.be.an('object');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.presentation.verified.should.equal(true);
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials.should.be.an('array');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].verified.should.equal(true);
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.should.be.an('object');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.credentialStatus
        .should.be.an('array');
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.credentialStatus[0]
        .verified.should.equal(true);
      // status value of `true` means revoked
      exchange.variables.results.didAuthn.verifyPresentationResults
        .results.credentials[0].results.credentialStatus[0]
        .value.should.equal(true);
    }
  });
});

describe('exchange with `verifyPresentationOptions` and ' +
  '`verifyPresentationResultSchema` enforcing status checks', () => {
  let capabilityAgent;

  // provision a VC to use in the workflow below
  let vcUnrevoked;
  let vcRevoked;
  let did;
  let signer;
  let keyData;
  let keyPair;
  let suite;

  // provision workflow that will require the provisioned VC above
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    keyData = {
      id: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv#' +
        'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      controller: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      type: 'Ed25519VerificationKey2020',
      publicKeyMultibase: 'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      privateKeyMultibase: 'zrv2rP9yjtz3YwCas9m6hnoPxmoqZV72xbCEuomXi4wwSS' +
        '4ShekesADYiAMHoxoqfyBDKQowGMvYx9rp6QGJ7Qbk7Y4'
    };
    keyPair = await Ed25519VerificationKey2020.from(keyData);
    suite = new Ed25519Signature2020({key: keyPair});

    ({did, signer} = await helpers.createDidProofSigner());

    const deps = await helpers.provisionDependencies();
    const {
      workflowIssueZcap,
      workflowCredentialStatusZcap,
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      issue: workflowIssueZcap,
      credentialStatus: workflowCredentialStatusZcap,
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    const credentialTemplates = [{
      type: 'jsonata',
      template: didAuthnCredentialTemplate
    }];

    // require semantically-named workflow steps
    const steps = {
      // DID Authn step, additionally require VC that was issued from
      // workflow 1
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: [{
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          }, {
            type: 'QueryByExample',
            credentialQuery: [{
              reason: 'We require a verifiable credential to pass this test',
              example: {
                '@context': [
                  'https://www.w3.org/ns/credentials/v2'
                ],
              }
            }]
          }],
          domain: baseUrl
        },
        verifyPresentationOptions: {
          checks: {
            credentialStatus: true
          }
        },
        verifyPresentationResultSchema: {
          type: 'JsonSchema',
          jsonSchema: statusBitZeroVerificationResultSchema
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, credentialTemplates, steps, initialStep,
      oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;

    slcRevocation = await vc.issue({
      credential: slcRevocation,
      documentLoader: _documentLoader,
      suite
    });
    vcUnrevoked = await vc.issue({
      credential: unsignedCredentialWithUnrevokedIndex,
      documentLoader: _documentLoader,
      suite
    });
    vcRevoked = await vc.issue({
      credential: unsignedCredentialWithRevokedIndex,
      documentLoader: _documentLoader,
      suite
    });
  });

  it('should pass with an unrevoked credential', async () => {
    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcUnrevoked
    });

    // post VP to get VP in response
    const response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    should.exist(response?.data?.verifiablePresentation);
    // ensure DID in VC matches `did`
    const {verifiablePresentation: vp} = response.data;
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);

    // exchange should be complete and contain the VP and original VC
    {
      let err;
      try {
        const {exchange} = await helpers.getExchange(
          {id: exchangeId, capabilityAgent});
        should.exist(exchange?.state);
        exchange.state.should.equal('complete');
        should.exist(exchange?.variables?.results?.didAuthn);
        should.exist(
          exchange?.variables?.results?.didAuthn?.verifiablePresentation);
        exchange?.variables?.results?.didAuthn.did.should.equal(did);
        exchange.variables.results.didAuthn.verifiablePresentation
          .should.deep.equal(verifiablePresentation);
      } catch(error) {
        err = error;
      }
      should.not.exist(err);
    }
  });
  it('should fail with a revoked credential', async () => {
    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcRevoked
    });

    // send VP containing revoked credential
    // this will fail the verifyPresentationResultSchema check
    let err;
    try {
      const response = await httpClient.post(
        exchangeId, {agent, json: {verifiablePresentation}});
      should.exist(response?.data?.verifiablePresentation);
    } catch(error) {
      err = error;
    }
    should.exist(err);
    err.data?.name?.should.equal('ValidationError');
  });
  it('should pass with a revoked credential when ', async () => {
    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcRevoked
    });

    // send VP containing revoked credential
    // this will fail the verifyPresentationResultSchema check
    let err;
    try {
      const response = await httpClient.post(
        exchangeId, {agent, json: {verifiablePresentation}});
      should.exist(response?.data?.verifiablePresentation);
    } catch(error) {
      err = error;
    }
    should.exist(err);
    err.data?.name?.should.equal('ValidationError');
  });
});

describe('exchange with `verifyPresentationResultSchema` checking correct ' +
 'usage of `verifyPresentationOptions`', () => {
  let capabilityAgent;

  // provision a VC to use in the workflow below
  let vcUnrevoked;
  let did;
  let signer;
  let keyData;
  let keyPair;
  let suite;

  // provision workflow that will require the provisioned VC above
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    keyData = {
      id: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv#' +
        'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      controller: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      type: 'Ed25519VerificationKey2020',
      publicKeyMultibase: 'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      privateKeyMultibase: 'zrv2rP9yjtz3YwCas9m6hnoPxmoqZV72xbCEuomXi4wwSS' +
        '4ShekesADYiAMHoxoqfyBDKQowGMvYx9rp6QGJ7Qbk7Y4'
    };
    keyPair = await Ed25519VerificationKey2020.from(keyData);
    suite = new Ed25519Signature2020({key: keyPair});

    ({did, signer} = await helpers.createDidProofSigner());

    slcRevocation = await vc.issue({
      credential: slcRevocation,
      documentLoader: _documentLoader,
      suite
    });
    vcUnrevoked = await vc.issue({
      credential: unsignedCredentialWithUnrevokedIndex,
      documentLoader: _documentLoader,
      suite
    });
  });

  it('should pass when `verifyPresentationOptions` enables status check ' +
    'and `verifyPresentationResultSchema` requires it', async () => {
    const deps = await helpers.provisionDependencies();
    const {
      workflowIssueZcap,
      workflowCredentialStatusZcap,
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      issue: workflowIssueZcap,
      credentialStatus: workflowCredentialStatusZcap,
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    const credentialTemplates = [{
      type: 'jsonata',
      template: didAuthnCredentialTemplate
    }];

    // require semantically-named workflow steps
    const steps = {
      // DID Authn step, additionally require VC that was issued from
      // workflow 1
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: [{
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          }, {
            type: 'QueryByExample',
            credentialQuery: [{
              reason: 'We require a verifiable credential to pass this test',
              example: {
                '@context': [
                  'https://www.w3.org/ns/credentials/v2'
                ],
              }
            }]
          }],
          domain: baseUrl
        },
        verifyPresentationOptions: {
          checks: {
            credentialStatus: true
          }
        },
        verifyPresentationResultSchema: {
          type: 'JsonSchema',
          jsonSchema: checksIncludeStatusVerificationResultSchema
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, credentialTemplates, steps, initialStep,
      oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;

    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcUnrevoked
    });

    // post VP to get VP in response
    const response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    should.exist(response?.data?.verifiablePresentation);
    // ensure DID in VC matches `did`
    const {verifiablePresentation: vp} = response.data;
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);

    // exchange should be complete and contain the VP and original VC
    {
      let err;
      try {
        const {exchange} = await helpers.getExchange(
          {id: exchangeId, capabilityAgent});
        should.exist(exchange?.state);
        exchange.state.should.equal('complete');
        should.exist(exchange?.variables?.results?.didAuthn);
        should.exist(
          exchange?.variables?.results?.didAuthn?.verifiablePresentation);
        exchange?.variables?.results?.didAuthn.did.should.equal(did);
        exchange.variables.results.didAuthn.verifiablePresentation
          .should.deep.equal(verifiablePresentation);
      } catch(error) {
        err = error;
      }
      should.not.exist(err);
    }
  });
  it('should fail when status checks are disabled but required by ' +
    '`verifyPresentationResultSchema`', async () => {

    const deps = await helpers.provisionDependencies();
    const {
      workflowIssueZcap,
      workflowCredentialStatusZcap,
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      issue: workflowIssueZcap,
      credentialStatus: workflowCredentialStatusZcap,
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    const credentialTemplates = [{
      type: 'jsonata',
      template: didAuthnCredentialTemplate
    }];

    // require semantically-named workflow steps
    const steps = {
      // DID Authn step, additionally require VC that was issued from
      // workflow 1
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: [{
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          }, {
            type: 'QueryByExample',
            credentialQuery: [{
              reason: 'We require a verifiable credential to pass this test',
              example: {
                '@context': [
                  'https://www.w3.org/ns/credentials/v2'
                ],
              }
            }]
          }],
          domain: baseUrl
        },
        verifyPresentationOptions: {
          checks: {
            credentialStatus: false
          }
        },
        verifyPresentationResultSchema: {
          type: 'JsonSchema',
          jsonSchema: checksIncludeStatusVerificationResultSchema
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, credentialTemplates, steps, initialStep,
      oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;

    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      // local target user
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });

    // generate VP
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential: vcUnrevoked
    });

    // send VP containing revoked credential
    // this will fail the verifyPresentationResultSchema check
    let err;
    try {
      const response = await httpClient.post(
        exchangeId, {agent, json: {verifiablePresentation}});
      should.exist(response?.data?.verifiablePresentation);
    } catch(error) {
      err = error;
    }
    should.exist(err);
    err.data?.name?.should.equal('ValidationError');
  });
});

describe('exchange with `verifyPresentationResultSchema` comparing the ' +
  'presenter to each credential subject', () => {
  let capabilityAgent;
  let did;
  let signer;
  let suite;
  let vcAboutPresenter;
  let vcAboutOther;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    const keyPair = await Ed25519VerificationKey2020.from({
      id: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv#' +
        'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      controller: 'did:key:z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      type: 'Ed25519VerificationKey2020',
      publicKeyMultibase: 'z6Mktpn6cXks1PBKLMgZH2VaahvCtBMF6K8eCa7HzrnuYLZv',
      privateKeyMultibase: 'zrv2rP9yjtz3YwCas9m6hnoPxmoqZV72xbCEuomXi4wwSS' +
        '4ShekesADYiAMHoxoqfyBDKQowGMvYx9rp6QGJ7Qbk7Y4'
    });
    suite = new Ed25519Signature2020({key: keyPair});

    ({did, signer} = await helpers.createDidProofSigner());

    const deps = await helpers.provisionDependencies();
    const {
      workflowIssueZcap,
      workflowCredentialStatusZcap,
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    const zcaps = {
      issue: workflowIssueZcap,
      credentialStatus: workflowCredentialStatusZcap,
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    const credentialTemplates = [{
      type: 'jsonata',
      template: didAuthnCredentialTemplate
    }];
    const steps = {
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: [{
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          }, {
            type: 'QueryByExample',
            credentialQuery: [{
              reason: 'We require a verifiable credential to pass this test',
              example: {
                '@context': ['https://www.w3.org/ns/credentials/v2']
              }
            }]
          }],
          domain: baseUrl
        },
        verifyPresentationResultSchema: {
          type: 'JsonSchema',
          jsonSchema: presenterIsSubjectVerificationResultSchema
        }
      }
    };
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, credentialTemplates, steps,
      initialStep: 'didAuthn', oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;

    const unsignedCredential = subjectId => ({
      '@context': [
        VC_V2_CONTEXT_URL,
        'https://w3id.org/security/suites/ed25519-2020/v1'
      ],
      id: `urn:uuid:${uuid()}`,
      type: ['VerifiableCredential', 'example:TestCredential'],
      credentialSubject: {id: subjectId, 'example:test': 'foo'},
      issuer: keyPair.controller
    });
    vcAboutPresenter = await vc.issue({
      credential: unsignedCredential(did),
      documentLoader: _documentLoader,
      suite
    });
    vcAboutOther = await vc.issue({
      credential: unsignedCredential(
        'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'),
      documentLoader: _documentLoader,
      suite
    });
  });

  async function _createExchange() {
    const {exchangeId} = await helpers.createCredentialOffer({
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId: `urn:uuid:${uuid()}`,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });
    return exchangeId;
  }

  async function _present({verifiableCredential}) {
    const exchangeId = await _createExchange();
    const {verifiablePresentation} = await helpers.createDidAuthnVP({
      domain: baseUrl,
      challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
      did, signer, verifiableCredential
    });
    return httpClient.post(exchangeId, {agent, json: {verifiablePresentation}});
  }

  it('should pass when the credential subject is the presenter', async () => {
    const response = await _present({verifiableCredential: vcAboutPresenter});
    should.exist(response?.data?.verifiablePresentation);
  });
  it('should fail when the credential subject is not the presenter',
    async () => {
      let err;
      try {
        await _present({verifiableCredential: vcAboutOther});
      } catch(error) {
        err = error;
      }
      should.exist(err);
      err.data.name.should.equal('ValidationError');
    });
  it('should fail when any credential subject is not the presenter',
    async () => {
      let err;
      try {
        await _present({
          verifiableCredential: [vcAboutPresenter, vcAboutOther]
        });
      } catch(error) {
        err = error;
      }
      should.exist(err);
      err.data.name.should.equal('ValidationError');
    });
  it('should fail when the proof naming the subject is not verified',
    async () => {
      const exchangeId = await _createExchange();
      const challenge = exchangeId.slice(exchangeId.lastIndexOf('/') + 1);

      // a presentation the subject signed for a different challenge
      const {verifiablePresentation: earlierPresentation} =
        await helpers.createDidAuthnVP({
          domain: baseUrl, challenge: 'a-different-challenge',
          did, signer, verifiableCredential: vcAboutPresenter
        });

      // another party adds its own proof with the current challenge
      const {signer: otherSigner} = await helpers.createDidProofSigner();
      const verifiablePresentation = await vc.signPresentation({
        presentation: earlierPresentation,
        suite: new Ed25519Signature2020({signer: otherSigner}),
        domain: baseUrl,
        challenge,
        documentLoader: _documentLoader
      });
      verifiablePresentation.proof.should.have.length(2);

      let err;
      try {
        await httpClient.post(
          exchangeId, {agent, json: {verifiablePresentation}});
      } catch(error) {
        err = error;
      }
      // the verifier rejects a presentation with an unverified proof, so the
      // exchange fails before `verifyPresentationResultSchema` is checked
      should.exist(err);
      err.data.name.should.equal('DataError');
    });
});

describe('`presenterIsSubjectVerificationResultSchema`', () => {
  const subject = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
  const other = 'did:key:z6MktLgcn9DxnSPCSXLopAnWTyPhyGpHbovsJfg5h9v6X2xF';
  const validate = compile({
    schema: presenterIsSubjectVerificationResultSchema
  });
  function _result({proofResults}) {
    return {
      verified: true,
      presentationResult: {verified: true, results: proofResults},
      credentialResults: [{credential: {credentialSubject: {id: subject}}}]
    };
  }

  it('should pass when the verified proof names the subject', () => {
    const {valid} = validate(_result({proofResults: [
      {verified: true, verificationMethod: {controller: subject}}
    ]}));
    valid.should.equal(true);
  });
  it('should fail when an unverified proof names the subject', () => {
    // a verifier older than `@bedrock/vc-verifier@24.4.1` reports a
    // presentation as verified when any one of its proofs verifies
    const {valid} = validate(_result({proofResults: [
      {verified: false, verificationMethod: {controller: subject}},
      {verified: true, verificationMethod: {controller: other}}
    ]}));
    valid.should.equal(false);
  });
});
