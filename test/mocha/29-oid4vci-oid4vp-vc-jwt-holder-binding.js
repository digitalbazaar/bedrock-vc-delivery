/*!
 * Copyright (c) 2026 Digital Bazaar, Inc.
 */
import * as helpers from './helpers.js';
import {
  OID4Client, oid4vp, parseCredentialOfferUrl
} from '@digitalbazaar/oid4-client';
import {agent} from '@bedrock/https-agent';
import {createPresentation} from '@digitalbazaar/vc';
import {mockData} from './mock.data.js';

const {baseUrl, nameCredentialDefinition} = mockData;
const credentialFormat = 'jwt_vc_json-ld';
const VC_CONTEXT_1 = 'https://www.w3.org/2018/credentials/v1';

const credentialTemplate = `
  {
    "@context": ["${VC_CONTEXT_1}"],
    "type": ["VerifiableCredential"],
    "credentialSubject": {"ex:name": "Jane Doe"}
  }
`;

const signerIsSubjectResultSchema = {
  type: 'object',
  required: ['presentationResult', 'credentialResults'],
  properties: {
    presentationResult: {
      type: 'object',
      required: ['results'],
      properties: {
        results: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            required: ['verified', 'verificationMethod'],
            properties: {
              verified: {const: true},
              verificationMethod: {
                type: 'object',
                required: ['controller'],
                properties: {controller: {type: 'string'}}
              }
            }
          }
        }
      }
    },
    credentialResults: {
      type: 'array',
      minItems: 1,
      items: {
        type: 'object',
        required: ['credential'],
        properties: {
          credential: {
            type: 'object',
            required: ['credentialSubject'],
            properties: {
              credentialSubject: {
                type: 'object',
                required: ['id'],
                properties: {
                  id: {
                    const: {
                      $data: '/presentationResult/results/0/' +
                        'verificationMethod/controller'
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
};

const holderIsSubjectPresentationSchema = {
  type: 'object',
  required: ['holder', 'verifiableCredential'],
  properties: {
    holder: {type: 'string'},
    verifiableCredential: {
      type: 'array',
      minItems: 1,
      items: {
        type: 'object',
        required: ['credentialSubject'],
        properties: {
          credentialSubject: {
            type: 'object',
            required: ['id'],
            properties: {id: {const: {$data: '/holder'}}}
          }
        }
      }
    }
  }
};

describe('exchange w/OID4VCI + OID4VP VC-JWT comparing presenter to ' +
  'subject', () => {
  let capabilityAgent;
  let credentialIssuer;
  let workflowId;
  let workflowRootZcap;

  before(async () => {
    credentialIssuer = await _createParty({didMethod: 'jwk'});
    const deps = await helpers.provisionDependencies({
      issuerOptions: {
        issueOptions: {envelope: {format: 'VC-JWT', algorithm: 'Ed25519'}}
      }
    });
    ({capabilityAgent} = deps);
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent,
      zcaps: {
        issue: deps.workflowIssueZcap,
        credentialStatus: deps.workflowCredentialStatusZcap,
        createChallenge: deps.workflowCreateChallengeZcap,
        verifyPresentation: deps.workflowVerifyPresentationZcap
      },
      configOptions: {
        credentialTemplates: [{type: 'jsonata', template: credentialTemplate}],
        initialStep: 'pickup',
        issuerInstances: [{
          supportedFormats: [credentialFormat],
          zcapReferenceIds: {issue: 'issue'}
        }],
        steps: {
          pickup: {
            stepTemplate: {
              type: 'jsonata',
              template: `
              {
                "presentationSchema": presentationSchema,
                "verifyPresentationResultSchema":
                  verifyPresentationResultSchema,
                "createChallenge": true,
                "verifiablePresentationRequest": {
                  "query": [{
                    "type": "QueryByExample",
                    "credentialQuery": [{
                      "reason": "Present a credential issued to you.",
                      "acceptedEnvelopes": ["application/jwt"],
                      "example": {
                        "@context": "${VC_CONTEXT_1}",
                        "type": "VerifiableCredential"
                      }
                    }]
                  }],
                  "domain": "${baseUrl}"
                },
                "openId": {
                  "createAuthorizationRequest": "authorizationRequest",
                  "client_id_scheme": "redirect_uri",
                  "client_id": globals.workflow.id &
                    "/exchanges/" &
                    globals.exchange.id &
                    "/openid/client/authorization/response"
                }
              }`
            }
          }
        }
      },
      oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;
  });

  it('issues to a presenter that is not the subject when no schema ' +
    'compares them', async () => {
    const subject = await _createParty();
    const credentialJwt = await _issueCredential({subject});
    const {issued} = await _pickUp({
      presenter: await _createParty(), credentialJwt
    });
    issued.should.equal(true);
  });

  describe('verifyPresentationResultSchema', () => {
    const schemas = {resultSchema: signerIsSubjectResultSchema};

    it('issues when the signer is the subject', async () => {
      const subject = await _createParty();
      const credentialJwt = await _issueCredential({subject});
      const {issued, error} = await _pickUp(
        {presenter: subject, credentialJwt, schemas});
      should.not.exist(error, error?.message);
      issued.should.equal(true);
    });

    it('rejects a signer that is not the subject', async () => {
      const subject = await _createParty();
      const credentialJwt = await _issueCredential({subject});
      const {issued, error} = await _pickUp(
        {presenter: await _createParty(), credentialJwt, schemas});
      issued.should.equal(false);
      _schemaErrorPaths(error).should.include(
        '.credentialResults[0].credential.credentialSubject.id');
    });

    it('rejects a signer that claims the subject as "iss"', async () => {
      const subject = await _createParty();
      const credentialJwt = await _issueCredential({subject});
      const {issued, error} = await _pickUp({
        presenter: await _createParty(), credentialJwt, schemas,
        claimedHolder: subject.did
      });
      issued.should.equal(false);
      error.data.error_description.should.equal('JWT validation failed.');
    });

    it('rejects a VC-JWT whose subject is only in "sub"', async () => {
      const subject = await _createParty();
      const credentialJwt = await _issueCredential(
        {subject, subjectIdInVc: false});
      const {issued, error} = await _pickUp(
        {presenter: subject, credentialJwt, schemas});
      issued.should.equal(false);
      error.data.details.errors[0].message.should.equal(
        'must have required property \'id\'');
    });
  });

  describe('presentationSchema', () => {
    const schemas = {presentationSchema: holderIsSubjectPresentationSchema};

    it('issues when the holder is the subject', async () => {
      const subject = await _createParty();
      const credentialJwt = await _issueCredential({subject});
      const {issued, error} = await _pickUp(
        {presenter: subject, credentialJwt, schemas});
      should.not.exist(error, error?.message);
      issued.should.equal(true);
    });

    it('rejects a holder that is not the subject', async () => {
      const subject = await _createParty();
      const credentialJwt = await _issueCredential({subject});
      const {issued, error} = await _pickUp(
        {presenter: await _createParty(), credentialJwt, schemas});
      issued.should.equal(false);
      _schemaErrorPaths(error).should.include(
        '.verifiableCredential[0].credentialSubject.id');
    });
  });

  async function _issueCredential({subject, subjectIdInVc = true}) {
    const now = Math.floor(Date.now() / 1000);
    const credentialSubject = {'ex:name': 'Jane Doe'};
    if(subjectIdInVc) {
      credentialSubject.id = subject.did;
    }
    return _signJwt({
      signer: credentialIssuer.signer,
      payload: {
        iss: credentialIssuer.did,
        sub: subject.did,
        nbf: now - 60,
        exp: now + 3600,
        vc: {
          '@context': [VC_CONTEXT_1],
          type: ['VerifiableCredential'],
          credentialSubject
        }
      }
    });
  }

  async function _pickUp({
    presenter, credentialJwt, schemas = {}, claimedHolder
  }) {
    const variables = {};
    if(schemas.presentationSchema) {
      variables.presentationSchema = {
        type: 'JsonSchema', jsonSchema: schemas.presentationSchema
      };
    }
    if(schemas.resultSchema) {
      variables.verifyPresentationResultSchema = {
        type: 'JsonSchema', jsonSchema: schemas.resultSchema
      };
    }
    const {offerUrl} = await helpers.createCredentialOffer({
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: nameCredentialDefinition,
      credentialFormat,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent, workflowId, workflowRootZcap, variables
    });
    const offer = parseCredentialOfferUrl({url: offerUrl});
    const client = await OID4Client.fromCredentialOffer({offer, agent});
    const requestCredential = () => client.requestCredential({
      credentialDefinition: nameCredentialDefinition,
      did: presenter.did,
      didProofSigner: presenter.signer,
      agent,
      format: credentialFormat
    });

    let presentationRequired;
    try {
      await requestCredential();
    } catch(e) {
      presentationRequired = e;
    }
    const authorizationRequest = presentationRequired?.cause?.cause?.data
      ?.authorization_request;
    should.exist(authorizationRequest);
    const {verifiablePresentationRequest} = await oid4vp.toVpr(
      {authorizationRequest});
    const {challenge, domain} = verifiablePresentationRequest;

    const presentation = createPresentation({
      holder: claimedHolder ?? presenter.did
    });
    presentation['@context'] = [VC_CONTEXT_1];
    presentation.verifiableCredential = [credentialJwt];
    const {jwt} = await helpers.envelopePresentation({
      verifiablePresentation: presentation, challenge, domain,
      signer: presenter.signer
    });

    try {
      await oid4vp.sendAuthorizationResponse({
        verifiablePresentation: presentation,
        authorizationRequest,
        vpToken: JSON.stringify(jwt),
        agent,
        presentationSubmission: {
          id: 'ex:example',
          definition_id: 'ex:definition',
          descriptor_map: []
        }
      });
      await requestCredential();
      return {issued: true};
    } catch(e) {
      return {issued: false, error: {message: e.message, data: e.cause?.data}};
    }
  }
});

async function _createParty({didMethod = 'key'} = {}) {
  const party = await helpers.createDidProofSigner(
    {didMethod, algorithm: 'P-256'});
  party.signer.algorithm = 'P-256';
  return party;
}

function _schemaErrorPaths(error) {
  return (error?.data?.details?.errors ?? []).map(e => e.details?.path);
}

async function _signJwt({payload, signer}) {
  const encode = value => Buffer.from(JSON.stringify(value))
    .toString('base64url');
  const signingInput =
    `${encode({alg: 'ES256', kid: signer.id, typ: 'JWT'})}.` +
    encode(payload);
  const signature = await signer.sign(
    {data: new TextEncoder().encode(signingInput)});
  return `${signingInput}.${Buffer.from(signature).toString('base64url')}`;
}
