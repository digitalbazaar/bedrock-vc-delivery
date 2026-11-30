/*!
 * Copyright (c) 2022-2026 Digital Bazaar, Inc.
 */
import * as helpers from './helpers.js';
import {poll, pollers, push} from '@bedrock/notify';
import {agent} from '@bedrock/https-agent';
import {documentLoader} from '@bedrock/jsonld-document-loader';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {httpClient} from '@digitalbazaar/http-client';
import {mockData} from './mock.data.js';
import {signPresentation} from '@digitalbazaar/vc';
import {randomUUID as uuid} from 'node:crypto';

const {
  baseUrl, didAuthnCredentialTemplate, genericCredentialTemplate
} = mockData;

describe('exchange w/ VC-API delivery + DID authn', () => {
  let capabilityAgent;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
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
      // DID Authn step
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: {
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          },
          domain: baseUrl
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
  });

  it('should pass when sending VP in single call', async () => {
    // https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html

    /* This flow demonstrates passing a DID Authn request and interact VC-API
    exchange URL through CHAPI. The request is passed to a "Claimed URL"
    which was registered on a user's device by a native app. The native app's
    domain also published a "manifest.json" file that expressed the same
    "Claimed URL" via `credential_handler.url='https://myapp.example/ch'` and
    `credential_handler.launchType='redirect'` (TBD). */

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
      // FIXME: add test with a `requiredDid` -- any presented VPs must include
      // DID Authn with a DID that matches the `requiredDid` value -- however,
      // this might be generalized into some other kind of VPR satisfaction
      // mechanism
    });

    const chapiRequest = {
      VerifiablePresentation: {
        query: {
          type: 'DIDAuthentication'
        },
        challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
        domain: baseUrl,
        interact: {
          service: [{
            type: 'VerifiableCredentialApiExchangeService',
            serviceEndpoint: exchangeId
          }]
        }
      }
    };
    // CHAPI could potentially be used to deliver the URL to a native app
    // that registered a "claimed URL" of `https://myapp.examples/ch`
    // like so:
    const claimedUrlFromChapi = 'https://myapp.example/ch?request=' +
      encodeURIComponent(JSON.stringify(chapiRequest));
    const parsedClaimedUrl = new URL(claimedUrlFromChapi);
    const parsedChapiRequest = JSON.parse(
      parsedClaimedUrl.searchParams.get('request'));

    // generate VP
    const {domain, challenge} = parsedChapiRequest.VerifiablePresentation;
    const {verifiablePresentation, did} = await helpers.createDidAuthnVP(
      {domain, challenge});

    // post VP to get VP in response
    const {
      VerifiablePresentation: {
        interact: {
          service: [{serviceEndpoint: url}]
        }
      }
    } = parsedChapiRequest;
    const response = await httpClient.post(
      url, {agent, json: {verifiablePresentation}});
    should.exist(response?.data?.verifiablePresentation);
    // ensure DID in VC matches `did`
    const {verifiablePresentation: vp} = response.data;
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);
  });

  it('should reject a VP when any of its proofs is not verified', async () => {
    const credentialId = `urn:uuid:${uuid()}`;
    const {exchangeId} = await helpers.createCredentialOffer({
      userId: 'urn:uuid:01cc3771-7c51-47ab-a3a3-6d34b47ae3c4',
      credentialDefinition: mockData.credentialDefinition,
      credentialId,
      preAuthorized: true,
      userPinRequired: false,
      capabilityAgent,
      workflowId,
      workflowRootZcap
    });
    const challenge = exchangeId.slice(exchangeId.lastIndexOf('/') + 1);

    // a DID Authn VP signed by another party for a different challenge;
    // its proof will not verify against this exchange's challenge
    const {verifiablePresentation: earlierPresentation} =
      await helpers.createDidAuthnVP({
        domain: baseUrl, challenge: 'a-different-challenge'
      });

    // the presenter adds its own proof with this exchange's challenge
    const {signer} = await helpers.createDidProofSigner();
    const verifiablePresentation = await signPresentation({
      presentation: earlierPresentation,
      suite: new Ed25519Signature2020({signer}),
      domain: baseUrl,
      challenge,
      documentLoader
    });
    verifiablePresentation.proof.should.have.length(2);

    let err;
    try {
      await httpClient.post(
        exchangeId, {agent, json: {verifiablePresentation}});
    } catch(e) {
      err = e;
    }
    // the verifier reports this like any other verification failure
    should.exist(err);
    err.status.should.equal(400);
    err.data.name.should.equal('DataError');
    err.data.details.verified.should.equal(false);
    err.data.details.error.name.should.equal('VerificationError');
    err.data.details.presentationResult.verified.should.equal(false);

    // exchange must not record a result or complete
    const {exchange} = await helpers.getExchange(
      {id: exchangeId, capabilityAgent});
    exchange.state.should.not.equal('complete');
    should.not.exist(exchange.variables?.results?.didAuthn);
  });

  it('should pass when sending VP in second call', async () => {
    // https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html

    /* This flow demonstrates passing a DID Authn request and interact VC-API
    exchange URL through CHAPI. The request is passed to a "Claimed URL"
    which was registered on a user's device by a native app. The native app's
    domain also published a "manifest.json" file that expressed the same
    "Claimed URL" via `credential_handler.url='https://myapp.example/ch'` and
    `credential_handler.launchType='redirect'` (TBD). */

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

    // exchange state should be pending
    {
      let err;
      try {
        const {exchange} = await helpers.getExchange(
          {id: exchangeId, capabilityAgent});
        should.exist(exchange?.state);
        exchange.state.should.equal('pending');
      } catch(error) {
        err = error;
      }
      should.not.exist(err);
    }

    const chapiRequest = {
      VerifiablePresentation: {
        query: {
          type: 'DIDAuthentication'
        },
        challenge: '3182bdea-63d9-11ea-b6de-3b7c1404d57f',
        domain: baseUrl,
        interact: {
          service: [{
            type: 'VerifiableCredentialApiExchangeService',
            serviceEndpoint: exchangeId
          }]
        }
      }
    };
    // CHAPI could potentially be used to deliver the URL to a native app
    // that registered a "claimed URL" of `https://myapp.examples/ch`
    // like so:
    const claimedUrlFromChapi = 'https://myapp.example/ch?request=' +
      encodeURIComponent(JSON.stringify(chapiRequest));
    const parsedClaimedUrl = new URL(claimedUrlFromChapi);
    const parsedChapiRequest = JSON.parse(
      parsedClaimedUrl.searchParams.get('request'));

    // post empty body to get VPR in response
    const {
      VerifiablePresentation: {
        interact: {
          service: [{serviceEndpoint: url}]
        }
      }
    } = parsedChapiRequest;
    const vprResponse = await httpClient.post(url, {agent, json: {}});
    should.exist(vprResponse?.data?.verifiablePresentationRequest);

    // exchange state should be active
    {
      // give exchange time to update as it can be an asynchronous state change
      await new Promise(r => setTimeout(r, 500));
      let err;
      try {
        const {exchange} = await helpers.getExchange(
          {id: exchangeId, capabilityAgent});
        should.exist(exchange?.state);
        exchange.state.should.equal('active');
      } catch(error) {
        err = error;
      }
      assertNoError(err);
    }

    // generate VP
    const {domain, challenge} = vprResponse.data.verifiablePresentationRequest;
    const {verifiablePresentation, did} = await helpers.createDidAuthnVP(
      {domain, challenge});

    // post VP to get VP w/VCs in response
    const vpResponse = await httpClient.post(
      url, {agent, json: {verifiablePresentation}});
    should.exist(vpResponse?.data?.verifiablePresentation);
    const {verifiablePresentation: vp} = vpResponse.data;
    // ensure DID in VC matches `did`
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);

    // exchange state should be complete
    {
      let err;
      try {
        const {exchange} = await helpers.getExchange(
          {id: exchangeId, capabilityAgent});
        should.exist(exchange?.state);
        exchange.state.should.equal('complete');
      } catch(error) {
        err = error;
      }
      should.not.exist(err);
    }
  });
});

describe('exchange w/ VC-API delivery + DID authn + generic template', () => {
  let capabilityAgent;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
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
      template: genericCredentialTemplate
    }];
    // require semantically-named workflow steps
    const steps = {
      // DID Authn step
      didAuthn: {
        createChallenge: true,
        verifiablePresentationRequest: {
          query: {
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          },
          domain: baseUrl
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
  });

  it('should pass', async () => {
    // https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html

    /* This flow demonstrates passing a DID Authn request and interact VC-API
    exchange URL through CHAPI. The request is passed to a "Claimed URL"
    which was registered on a user's device by a native app. The native app's
    domain also published a "manifest.json" file that expressed the same
    "Claimed URL" via `credential_handler.url='https://myapp.example/ch'` and
    `credential_handler.launchType='redirect'` (TBD). */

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
      workflowRootZcap,
      variables: {
        credentialId,
        vc: `{
            '@context': [
              'https://www.w3.org/2018/credentials/v1',
              'https://www.w3.org/2018/credentials/examples/v1'
            ],
            'id': $credentialId,
            'issuanceDate': $issuanceDate,
            'type': [
              'VerifiableCredential',
              'UniversityDegreeCredential'
            ],
            'credentialSubject': {
              'id': $results.didAuthn.did,
              'degree': {
                'type': 'BachelorDegree',
                'name': 'Bachelor of Science and Arts'
              }
            }
          }`
      }
      // FIXME: add test with a `requiredDid` -- any presented VPs must include
      // DID Authn with a DID that matches the `requiredDid` value -- however,
      // this might be generalized into some other kind of VPR satisfaction
      // mechanism
    });

    const chapiRequest = {
      VerifiablePresentation: {
        query: {
          type: 'DIDAuthentication'
        },
        challenge: exchangeId.slice(exchangeId.lastIndexOf('/') + 1),
        domain: baseUrl,
        interact: {
          service: [{
            type: 'VerifiableCredentialApiExchangeService',
            serviceEndpoint: exchangeId
          }]
        }
      }
    };
    // CHAPI could potentially be used to deliver the URL to a native app
    // that registered a "claimed URL" of `https://myapp.examples/ch`
    // like so:
    const claimedUrlFromChapi = 'https://myapp.example/ch?request=' +
      encodeURIComponent(JSON.stringify(chapiRequest));
    const parsedClaimedUrl = new URL(claimedUrlFromChapi);
    const parsedChapiRequest = JSON.parse(
      parsedClaimedUrl.searchParams.get('request'));

    // generate VP
    const {domain, challenge} = parsedChapiRequest.VerifiablePresentation;
    const {verifiablePresentation, did} = await helpers.createDidAuthnVP(
      {domain, challenge});

    // post VP to get VP in response
    const {
      VerifiablePresentation: {
        interact: {
          service: [{serviceEndpoint: url}]
        }
      }
    } = parsedChapiRequest;
    const response = await httpClient.post(
      url, {agent, json: {verifiablePresentation}});
    should.exist(response?.data?.verifiablePresentation);
    // ensure DID in VC matches `did`
    const {verifiablePresentation: vp} = response.data;
    should.exist(vp?.verifiableCredential?.[0]?.credentialSubject?.id);
    const {verifiableCredential: [vc]} = vp;
    vc.credentialSubject.id.should.equal(did);
    // ensure VC ID matches
    should.exist(vc.id);
    vc.id.should.equal(credentialId);
  });
});

describe('exchange w/ VC-API presentation + templated DID authn', () => {
  let capabilityAgent;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    const deps = await helpers.provisionDependencies();
    const {
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    // require semantically-named workflow steps
    const steps = {
      // DID Authn step
      didAuthn: {
        stepTemplate: {
          type: 'jsonata',
          template: `
          {
            "createChallenge": true,
            "verifiablePresentationRequest": {
              "query": query,
              "domain": domain
            }
          }`
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, steps, initialStep
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;
  });

  it('should pass', async () => {
    // create an exchange with appropriate variables for the step template
    const exchange = {
      // 15 minute expiry in seconds
      ttl: 60 * 15,
      // template variables
      variables: {
        query: {
          type: 'DIDAuthentication',
          acceptedMethods: [{method: 'key'}]
        },
        domain: 'some-random-string-that-should-work'
      }
    };
    const {id: exchangeId} = await helpers.createExchange({
      url: `${workflowId}/exchanges`,
      capabilityAgent, capability: workflowRootZcap, exchange
    });

    // post to exchange URL to get expected VPR
    let response = await httpClient.post(
      exchangeId, {agent, json: {}});
    should.exist(response?.data?.verifiablePresentationRequest);
    const {data: {verifiablePresentationRequest: vpr}} = response;
    const expectedVpr = {
      query: {
        type: 'DIDAuthentication',
        acceptedMethods: [{method: 'key'}]
      },
      domain: exchange.variables.domain
    };
    expectedVpr.query.should.deep.equal(vpr.query);
    expectedVpr.domain.should.deep.equal(vpr.domain);
    should.exist(vpr.challenge);

    // generate VP
    const {domain, challenge} = vpr;
    const {verifiablePresentation, did} = await helpers.createDidAuthnVP(
      {domain, challenge});

    response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    // should be no VP nor VPR in the response, indicating the end of the
    // exchange (and nothing was issued, just presented)
    should.not.exist(response?.data?.verifiablePresentation);
    should.not.exist(response?.data?.verifiablePresentationRequest);

    // exchange should be complete and contain the submitted VPR
    // exchange state should be complete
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
});

describe('exchange w/ VC-API presentation + templated VPR', () => {
  let capabilityAgent;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    const deps = await helpers.provisionDependencies();
    const {
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    // require semantically-named workflow steps
    const steps = {
      // DID Authn step
      didAuthn: {
        stepTemplate: {
          type: 'jsonata',
          template: `
          {
            "createChallenge": true,
            "verifiablePresentationRequest": verifiablePresentationRequest
          }`
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, steps, initialStep
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;
  });

  it('should pass', async () => {
    // create an exchange with appropriate variables for the step template
    const exchange = {
      // 15 minute expiry in seconds
      ttl: 60 * 15,
      // template variables
      variables: {
        verifiablePresentationRequest: {
          query: {
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          },
          domain: baseUrl
        }
      }
    };
    const {id: exchangeId} = await helpers.createExchange({
      url: `${workflowId}/exchanges`,
      capabilityAgent, capability: workflowRootZcap, exchange
    });

    // post to exchange URL to get expected VPR
    let response = await httpClient.post(
      exchangeId, {agent, json: {}});
    should.exist(response?.data?.verifiablePresentationRequest);
    const {data: {verifiablePresentationRequest: vpr}} = response;
    const expectedVpr = {
      query: {
        type: 'DIDAuthentication',
        acceptedMethods: [{method: 'key'}]
      },
      domain: baseUrl
    };
    expectedVpr.query.should.deep.equal(vpr.query);
    expectedVpr.domain.should.deep.equal(vpr.domain);
    should.exist(vpr.challenge);

    // generate VP
    const {domain, challenge} = vpr;
    const {verifiablePresentation, did} = await helpers.createDidAuthnVP(
      {domain, challenge});

    response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    // should be no VP nor VPR in the response, indicating the end of the
    // exchange (and nothing was issued, just presented)
    should.not.exist(response?.data?.verifiablePresentation);
    should.not.exist(response?.data?.verifiablePresentationRequest);

    // exchange should be complete and contain the submitted VPR
    // exchange state should be complete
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
});

describe('exchange w/ VC-API presentation + templated VPR + callback', () => {
  let capabilityAgent;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    const deps = await helpers.provisionDependencies();
    const {
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent} = deps);

    // create workflow instance w/ oauth2-based authz
    const zcaps = {
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };
    // require semantically-named workflow steps
    const steps = {
      // DID Authn step
      didAuthn: {
        stepTemplate: {
          type: 'jsonata',
          template: `
          {
            "createChallenge": true,
            "verifiablePresentationRequest": verifiablePresentationRequest,
            "callback": {
              "url": callbackUrl
            }
          }`
        }
      }
    };
    // set initial step
    const initialStep = 'didAuthn';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, steps, initialStep
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;
  });

  it('should pass', async () => {
    // create poller
    const pollExchange = pollers.createExchangePoller({
      zcapClient: helpers.createZcapClient({capabilityAgent}),
      capability: workflowRootZcap,
      filterExchange({exchange}) {
        // return only the information that should be accessible to the client
        return {
          exchange: {
            state: exchange.state,
            did: exchange?.variables?.results?.didAuthn.did
          }
        };
      }
    });

    // create a push token
    const {token} = await push.createPushToken({event: 'exchangeUpdated'});

    // create an exchange with appropriate variables for the step template
    const exchange = {
      // 15 minute expiry in seconds
      ttl: 60 * 15,
      // template variables
      variables: {
        callbackUrl: `${baseUrl}/callbacks/${token}`,
        verifiablePresentationRequest: {
          query: {
            type: 'DIDAuthentication',
            acceptedMethods: [{method: 'key'}]
          },
          domain: baseUrl
        }
      }
    };
    const {id: exchangeId} = await helpers.createExchange({
      url: `${workflowId}/exchanges`,
      capabilityAgent, capability: workflowRootZcap, exchange
    });

    // poll the exchange to see `pending` state
    {
      const result = await poll({id: exchangeId, poller: pollExchange});
      result.value.should.deep.equal({
        exchange: {state: 'pending', did: undefined}
      });
    }

    // post to exchange URL to get expected VPR
    let response = await httpClient.post(
      exchangeId, {agent, json: {}});
    should.exist(response?.data?.verifiablePresentationRequest);
    const {data: {verifiablePresentationRequest: vpr}} = response;
    const expectedVpr = {
      query: {
        type: 'DIDAuthentication',
        acceptedMethods: [{method: 'key'}]
      },
      domain: baseUrl
    };
    expectedVpr.query.should.deep.equal(vpr.query);
    expectedVpr.domain.should.deep.equal(vpr.domain);
    should.exist(vpr.challenge);

    // poll the exchange to still see `pending` state
    {
      const result = await poll({id: exchangeId, poller: pollExchange});
      result.value.should.deep.equal({
        exchange: {state: 'pending', did: undefined}
      });
    }

    // prepare callback URL
    // note: `Promise.withResolvers()` not available on node 20 so can't use
    let callbackResolve;
    const callbackPromise = new Promise(r => callbackResolve = r);
    helpers.PUSH_NOTIFICATION_CALLBACK_DATA.expectedExchangeId = exchangeId;
    helpers.PUSH_NOTIFICATION_CALLBACK_DATA.resolve = callbackResolve;

    // generate VP
    const {domain, challenge} = vpr;
    const {verifiablePresentation, did} = await helpers.createDidAuthnVP(
      {domain, challenge});

    response = await httpClient.post(
      exchangeId, {agent, json: {verifiablePresentation}});
    // should be no VP nor VPR in the response, indicating the end of the
    // exchange (and nothing was issued, just presented)
    should.not.exist(response?.data?.verifiablePresentation);
    should.not.exist(response?.data?.verifiablePresentationRequest);

    // wait for callback to be called
    const callbackMatch = await callbackPromise;

    // confirm callback URL was used
    callbackMatch.should.equal(true);

    // poll the exchange to see updated `complete` state
    {
      const result = await poll({
        id: exchangeId, poller: pollExchange, useCache: false
      });
      result.value.should.deep.equal({
        exchange: {state: 'complete', did}
      });
    }
  });
});
