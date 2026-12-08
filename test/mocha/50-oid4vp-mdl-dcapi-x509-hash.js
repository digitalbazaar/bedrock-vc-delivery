/*!
 * Copyright (c) 2026 Digital Bazaar, Inc.
 */
import * as helpers from './helpers.js';
import * as mdlUtils from './mdlUtils.js';
import {createHash, randomUUID as uuid, X509Certificate} from 'node:crypto';
import {agent} from '@bedrock/https-agent';
import {httpClient} from '@digitalbazaar/http-client';
import {IsoMdocDcApi} from '@owf/mdoc';
import {oid4vp} from '@digitalbazaar/oid4-client';

const {getAuthorizationRequest} = oid4vp;

// only the OID4VP 1.0 signed request flow is under test here (as used by the
// Google Wallet Verifier Registrar route)
const PROTOCOL_NAMES = ['OID4VP'];

// dummy value; only checked for pass-through
const TEST_GW_RP_METADATA_BYTES = 'dGVzdC1nd2FsbGV0LXJwLW1ldGFkYXRh';
const TEST_VP_FORMATS_SUPPORTED = {
  mso_mdoc: {
    issuerauth_alg_values: [-7],
    deviceauth_alg_values: [-7]
  }
};

describe('DC-API presentation (x509_hash)', () => {
  const leafDnsName = 'mdl.reader.example';
  let capabilityAgent;
  let deviceKeyPair;
  // `mdocCertChain` is for verifying the mDL issuer's signature
  let mdocCertChain;
  // old `mdoc` interface from `@auth0/mdl`
  let mdoc;
  // new `issuerSigned` mdoc interface from `@owf/mdoc`
  let issuerSigned;
  // `authorizationRequestPrivateKeyJwk`, `x5c`, and `trustedCertificates` are
  // for verifying the mDL reader's signature, they are not for mDL issuers
  let authorizationRequestPrivateKeyJwk;
  let x5c;
  let clientIdHash;
  let trustedCertificates;
  let signAuthorizationRequestRefId;
  let workflowId;
  let workflowRootZcap;
  beforeEach(async () => {
    // add `mdoc` config to verifier config options
    const caStoreId = `urn:mdoc-ca-store:${uuid()}`;
    const verifierOptions = {
      verifyOptions: {
        mdoc: {
          caStores: [caStoreId]
        }
      }
    };
    const deps = await helpers.provisionDependencies({verifierOptions});
    const {
      workflowCreateChallengeZcap,
      workflowVerifyPresentationZcap
    } = deps;
    ({capabilityAgent, mdocCertChain} = deps);

    const zcaps = {
      createChallenge: workflowCreateChallengeZcap,
      verifyPresentation: workflowVerifyPresentationZcap
    };

    // create OID4VP authz request signing params
    const authzRequestSigningParams = await helpers
      .createWorkflowOid4vpAuthzRequestSigningParams({
        capabilityAgent,
        leafConfig: {
          dnsName: leafDnsName,
          // FIXME: leaf must be marked as a CA to pass verification;
          // investigate to see if this is correct or not and adjust
          // accordingly
          cA: true,
        },
        // note: set to `false` to use zcap for authz signing private key
        // instead of a `privateKeyJwk`
        returnPrivateKeyJwk: true
      });
    ({
      authorizationRequestPrivateKeyJwk,
      x5c,
      trustedCertificates
    } = authzRequestSigningParams);

    // `x509_hash` client ID: base64url (no padding) SHA-256 of leaf cert DER
    clientIdHash = createHash('sha256')
      .update(Buffer.from(x5c[0], 'base64'))
      .digest('base64url');

    // only present if `returnPrivateKeyJwk: false` above
    const {signAuthorizationRequestZcap} = authzRequestSigningParams;
    if(signAuthorizationRequestZcap) {
      signAuthorizationRequestRefId = `urn:uuid:${uuid()}`;
      zcaps[signAuthorizationRequestRefId] = signAuthorizationRequestZcap;
    }

    // create workflow instance w/ oauth2-based authz
    // require semantically-named workflow steps
    const steps = {
      myStep: {
        stepTemplate: {
          type: 'jsonata',
          template: _createStepTemplate({
            leafDnsName, x5c, clientIdHash, signAuthorizationRequestRefId,
            authorizationRequestPrivateKeyJwk
          })
        }
      }
    };

    // set initial step
    const initialStep = 'myStep';
    const workflowConfig = await helpers.createWorkflowConfig({
      capabilityAgent, zcaps, steps, initialStep, oauth2: true
    });
    workflowId = workflowConfig.id;
    workflowRootZcap = `urn:zcap:root:${encodeURIComponent(workflowId)}`;

    // issue mDL for presentation below...

    // get device key pair
    deviceKeyPair = await mdlUtils.generateDeviceKeyPair();

    // issue an MDL
    const issuerPrivateJwk = mdocCertChain.leaf.subject.jwk;
    const issuerCertificate = mdocCertChain.leaf.pemCertificate;
    const mdocIssuanceResult = await mdlUtils.issue({
      issuerPrivateJwk, issuerCertificate,
      devicePublicJwk: deviceKeyPair.publicJwk
    });
    mdoc = mdocIssuanceResult.mdoc;
    issuerSigned = mdocIssuanceResult.issuerSigned;
  });

  it('should pass', async () => {
    // uncomment for testing / developing individual protocols
    //await _executeExchange({protocolName: 'vcapi'});
    //await _executeExchange({protocolName: '18013-7-Annex-C'});
    //await _executeExchange({protocolName: '18013-7-Annex-D'});
    for(const protocolName of PROTOCOL_NAMES) {
      await _executeExchange({protocolName});
    }
  });

  it('should sign an x509_hash request without the flag', async () => {
    const exchange = _createExchangeRequest();
    const {id: exchangeId} = await helpers.createExchange({
      url: `${workflowId}/exchanges`,
      capabilityAgent, capability: workflowRootZcap, exchange
    });
    const authzReqUrl = `${exchangeId}/openid/clients/no-signed-flag` +
      '/authorization/request';
    const searchParams = new URLSearchParams({
      client_id: `x509_hash:${clientIdHash}`,
      request_uri: authzReqUrl
    });
    // `getAuthorizationRequest` rejects an unsigned `x509_hash` request
    const {authorizationRequest} = await getAuthorizationRequest({
      url: 'openid4vp://?' + searchParams.toString(),
      getTrustedCertificates: async () => trustedCertificates,
      agent
    });
    authorizationRequest.client_metadata.require_signed_request_object
      .should.equal(true);
  });

  async function _executeExchange({protocolName}) {
    // create an exchange
    const exchange = _createExchangeRequest();
    const {id: exchangeId} = await helpers.createExchange({
      url: `${workflowId}/exchanges`,
      capabilityAgent, capability: workflowRootZcap, exchange
    });

    const getTrustedCertificates = async () => trustedCertificates;

    // save `presentation_definition` for use with current old API for
    // creating mdoc presentation
    let presentationDefinition;

    // always fetch *all* possible authz requests to ensure a single button
    // DC API implementation would work by including all requests at once
    const authzRequestMap = new Map();
    for(const name of PROTOCOL_NAMES) {
      let authzReqUrl;
      if(name === 'vcapi') {
        authzReqUrl = `${exchangeId}/request`;
      } else {
        const profileName = encodeURIComponent(
          name === 'OID4VP' ? 'default' : name);
        authzReqUrl =
          `${exchangeId}/openid/clients/${profileName}/authorization/request`;
      }

      let authorizationRequest;
      let dcApiRequest;
      let oid4vpUrl;
      if(name === 'vcapi') {
        // fetch authz request as a simple HTTPS request
        const response = await httpClient.get(authzReqUrl, {agent});
        should.exist(response.data?.verifiablePresentationRequest);
        //console.dir({vcApiAuthzRequest: response.data}, {depth: Infinity});
        authorizationRequest = response.data;

        dcApiRequest = {
          protocol: 'vcalm',
          data: {
            interactionUrl: `${exchangeId}/protocols?iuv=1`
          }
        };
      } else if(name === '18013-7-Annex-C') {
        // fetch authz request as a simple HTTPS request
        const response = await httpClient.get(authzReqUrl, {agent});
        should.exist(response.data?.request);
        should.exist(response.data?.meta?.authorizationRequest);
        const {request} = response.data;
        should.exist(request?.protocol);
        request.protocol.should.equal('org-iso-mdoc');
        should.exist(request.data?.deviceRequest);
        request.data.deviceRequest.should.be.a('string');
        should.exist(request.data?.encryptionInfo);
        request.data.encryptionInfo.should.be.a('string');

        dcApiRequest = request;
        authorizationRequest = response.data.meta.authorizationRequest;
      } else {
        // `openid4vp` URL should be:
        const searchParams = new URLSearchParams({
          client_id: `x509_hash:${clientIdHash}`,
          request_uri: authzReqUrl,
          request_uri_method: 'post'
        });
        oid4vpUrl = 'openid4vp://?' + searchParams.toString();

        // confirm oid4vp URL matches the one in `protocols`
        const protocolsUrl = `${exchangeId}/protocols`;
        const response = await httpClient.get(protocolsUrl, {agent});
        should.exist(response);
        should.exist(response.data);
        should.exist(response.data.protocols);
        should.exist(response.data.protocols.vcapi);
        response.data.protocols.vcapi.should.equal(exchangeId);
        should.exist(response.data.protocols[name]);

        // get authorization request
        ({authorizationRequest} = await getAuthorizationRequest(
          {url: oid4vpUrl, getTrustedCertificates, agent}));
        // client ID should be prefixed
        should.exist(authorizationRequest);
        should.exist(authorizationRequest.client_id.should.equal(
          `x509_hash:${clientIdHash}`
        ));
        // PE should be auto-generated
        should.exist(authorizationRequest.presentation_definition);
        authorizationRequest.presentation_definition.id.should.be.a('string');
        authorizationRequest.presentation_definition.input_descriptors.should.be
          .an('array');
        authorizationRequest.response_mode.should.equal('dc_api.jwt');
        authorizationRequest.nonce.should.be.a('string');
        const {client_metadata} = authorizationRequest;
        // client profile values pass through untouched
        client_metadata.vp_formats_supported
          .should.deep.equal(TEST_VP_FORMATS_SUPPORTED);
        client_metadata.gw_rp_metadata_bytes
          .should.equal(TEST_GW_RP_METADATA_BYTES);
        // legacy field still present for pre-OID4VP 1.0 wallets
        client_metadata.vp_formats.should.include.keys(['mso_mdoc']);
        // generated response encryption key
        client_metadata.jwks.keys[0].alg.should.equal('ECDH-ES');
        client_metadata.jwks.keys[0].use.should.equal('enc');
        // ensure DCQL is set
        should.exist(authorizationRequest.dcql_query);

        dcApiRequest = {
          protocol: 'openid4vp-v1-signed',
          data: {
            response_type: 'vp_token',
            nonce: authorizationRequest.nonce,
            dcql_query: authorizationRequest.dcql_query
          }
        };

        presentationDefinition = authorizationRequest.presentation_definition;
      }

      // save authz request; would be included in a single DC API request
      authzRequestMap.set(name, {
        oid4vpUrl,
        dcApiRequest,
        authorizationRequest
      });
    }

    // choose `protocolName`-specific authz request for processing as the
    // DC API internals would
    const {
      authorizationRequest, dcApiRequest
    } = authzRequestMap.get(protocolName);

    // generate mdoc device response as VP...
    let handover;
    let recipientPublicJwk;
    const origin = `https://${leafDnsName}`;

    if(dcApiRequest.protocol === 'vcalm') {
      const {verifiablePresentationRequest} = authorizationRequest;
      recipientPublicJwk = verifiablePresentationRequest
        .acceptedEncryption.jwks[0];
      // create an mdoc Annex D handover
      handover = {
        type: 'OpenID4VPDCAPIHandover',
        origin,
        nonce: verifiablePresentationRequest.challenge,
        recipientPublicJwk
      };
    } else if(dcApiRequest.protocol === 'org-iso-mdoc') {
      const parsedRequest = await IsoMdocDcApi.parseRequest({
        request: dcApiRequest.data, origin,
        trustedReaderCertificates: trustedCertificates.map(
          c => new Uint8Array(new X509Certificate(c).raw))
      }, mdlUtils.mdocContext);

      // get key in JWK format
      const {recipientPublicKey} = parsedRequest.encryptionInfo;
      recipientPublicJwk = mdlUtils.coseKeyToJwk({
        coseKey: recipientPublicKey
      });

      // create an mdoc Annex C handover
      handover = {
        type: 'dcapi',
        origin,
        nonce: parsedRequest.encryptionInfo.nonce,
        recipientPublicJwk
      };
      // a wallet's `SessionTranscript` (over the `EncryptionInfo` as received)
      // must equal the one oid4-client rebuilds for decryption
      const expected = await oid4vp.mdoc.encodeSessionTranscript({
        handover, raw: true
      });
      Buffer.from(parsedRequest.sessionTranscript.encode())
        .should.eql(Buffer.from(expected));
    } else {
      // select recipient public key for encryption
      recipientPublicJwk = oid4vp.authzResponse.selectRecipientPublicJwk({
        authorizationRequest
      });

      // create an mdoc Annex D handover
      handover = {
        type: 'OpenID4VPDCAPIHandover',
        origin,
        nonce: authorizationRequest.nonce,
        recipientPublicJwk
      };
    }

    //console.dir({clientHandover: handover}, {depth: Infinity});

    // create mDL enveloped credential
    const {
      envelopedVerifiableCredential, verifiablePresentation
    } = await mdlUtils.createEnvelopedData({
      dcApiRequest,
      origin: `https://${leafDnsName}`,
      presentationDefinition: authorizationRequest?.presentation_definition ??
        presentationDefinition,
      mdoc, issuerSigned,
      handover,
      devicePrivateJwk: deviceKeyPair.privateJwk,
      trustedReaderCertificates: trustedCertificates.map(
        c => new Uint8Array(new X509Certificate(c).raw))
    });

    // `vpToken` format depends on `response_mode`; response modes under test
    // here both use a base64url-encoded mdoc device response, but differ in
    // how it is wrapped
    const b64Mdoc = envelopedVerifiableCredential.id.slice(
      envelopedVerifiableCredential.id.indexOf(',') + 1);
    const b64UrlMDoc = Buffer.from(b64Mdoc, 'base64').toString('base64url');
    let vpToken;
    if(dcApiRequest.protocol === 'org-iso-mdoc') {
      // use base64url-encoded mdoc device response directly
      vpToken = b64UrlMDoc;
    } else {
      // default to a credential response object with a key identifying the
      // DCQL credential query and an array with a base64url-encoded mdoc
      // device response as its single element
      vpToken = {'mdl-id': [b64UrlMDoc]};
    }

    // get expected presentation response
    let expectedPresentation;
    {
      const deviceResponse = Buffer.from(b64UrlMDoc, 'base64url');
      expectedPresentation = await mdlUtils.verifyPresentation({
        deviceResponse, handover,
        trustedCertificates: [mdocCertChain.intermediate.pemCertificate]
      });
      should.exist(expectedPresentation);
    }

    let result;
    if(dcApiRequest.protocol === 'vcalm') {
      //console.dir({presentation: verifiablePresentation}, {depth: Infinity});

      // create encrypted presentation
      const {authorizationResponse} = await oid4vp.authzResponse.create({
        verifiablePresentation,
        presentationSubmission: false,
        encryptionOptions: {
          mdoc: {handover},
          recipientPublicJwk
        }
      });
      const encryptedPresentation = {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: 'EnvelopedVerifiablePresentation',
        id: `data:application/jwt,${authorizationResponse.response}`
      };

      // send response
      const response = await httpClient.post(exchangeId, {
        agent,
        json: {verifiablePresentation: encryptedPresentation}
      });
      //console.dir({responseData: response.data});
      result = response.data;
    } else {
      // send authorization response
      ({result} = await oid4vp.sendAuthorizationResponse({
        vpToken,
        // hacky; `vpToken` media type is inaccurate when a DCQL response
        // wrapper encapsulates the base64url-encoded mdoc device response;
        // this should be fixed in `@digitalbazaar/oid4-client`, not here
        vpTokenMediaType: 'application/mdoc-vp-token',
        authorizationRequest, agent,
        encryptionOptions: {
          mdoc: {handover},
          recipientPublicJwk
        }
      }));
    }
    should.exist(result);

    // exchange should be complete and contain the VP and protocol-based result
    // exchange state should be complete
    {
      let err;
      try {
        const {exchange} = await helpers.getExchange(
          {id: exchangeId, capabilityAgent});
        should.exist(exchange?.state);
        exchange.state.should.equal('complete');
        should.exist(exchange.variables?.results?.myStep);
        should.exist(
          exchange.variables?.results?.myStep?.verifiablePresentation);
        if(dcApiRequest.protocol === 'vcalm') {
          exchange.variables.results.myStep.verifiablePresentation
            .should.deep.equal(expectedPresentation);
        } else {
          exchange.variables.results.myStep.verifiablePresentation
            .should.deep.equal(expectedPresentation);
          should.exist(exchange.variables.results.myStep.openId);
          exchange.variables.results.myStep.openId.authorizationRequest
            .should.deep.equal(authorizationRequest);
        }
      } catch(error) {
        err = error;
      }
      assertNoError(err);
    }
  }
});

function _createExchangeRequest() {
  return {
    // 15 minute expiry in seconds
    ttl: 60 * 15,
    // template variables
    variables: {}
  };
}

function _createClientProfile({
  protocolName, responseMode,
  leafDnsName, x5c, clientIdHash, requireSigned = true,
  signAuthorizationRequestRefId, authorizationRequestPrivateKeyJwk
}) {
  const client_metadata = {
    gw_rp_metadata_bytes: TEST_GW_RP_METADATA_BYTES,
    vp_formats_supported: structuredClone(TEST_VP_FORMATS_SUPPORTED)
  };
  if(requireSigned) {
    // enable signed authz request
    client_metadata.require_signed_request_object = true;
  }
  return {
    // ensure each created authz request gets stored in a different variable
    createAuthorizationRequest: `/authorizationRequest/${protocolName}`,
    response_mode: responseMode,
    // prefix `x509_hash:` is added by vc-delivery
    client_id: clientIdHash,
    client_id_scheme: 'x509_hash',
    client_metadata,
    expected_origins: [`https://${leafDnsName}`],
    authorizationRequestSigningParameters: {
      privateKeyJwk: authorizationRequestPrivateKeyJwk,
      x5c
    },
    dcql_query: {
      credentials: [{
        id: 'mdl-id',
        format: 'mso_mdoc',
        meta: {
          doctype_value: 'org.iso.18013.5.1.mDL'
        },
        claims: [{
          path: ['org.iso.18013.5.1', 'age_over_21'],
          intent_to_retain: false
        }]
      }]
    },
    protocolUrlParameters: {
      name: protocolName,
      scheme: responseMode === 'dc_api' ? 'https' : 'openid4vp'
    },
    zcapReferenceIds: {
      signAuthorizationRequest: signAuthorizationRequestRefId
    }
  };
}

function _createStepTemplate({
  leafDnsName, x5c, clientIdHash,
  signAuthorizationRequestRefId, authorizationRequestPrivateKeyJwk
}) {
  const templateObject = {
    acceptedEncryption: {required: false},
    allowUnprotectedPresentation: true,
    createChallenge: true,
    verifiablePresentationRequest: {
      query: [{
        type: 'QueryByExample',
        group: 'vc',
        credentialQuery: {
          reason: 'You must be over 18 years old to use this service.',
          example: {
            '@context': [
              'https://www.w3.org/ns/credentials/v2',
              'https://w3id.org/vdl/v2'
            ],
            type: 'Iso18013DriversLicenseCredential',
            credentialSubject: {
              driversLicense: {
                age_over_18: true
              }
            }
          }
        }
      }, {
        type: 'QueryByExample',
        group: 'mdl',
        credentialQuery: {
          example: {
            'org.iso.18013.5.1': {
              age_over_21: ''
            }
          },
          acceptedEnvelopes: [{
            mediaType: 'application/mdoc',
            meta: {docType: 'org.iso.18013.5.1.mDL'}
          }]
        }
      }],
      domain: `https://${leafDnsName}`
    },
    openId: {
      clientProfiles: {
        default: _createClientProfile({
          protocolName: 'OID4VP',
          responseMode: 'dc_api.jwt',
          leafDnsName, x5c, clientIdHash,
          signAuthorizationRequestRefId, authorizationRequestPrivateKeyJwk
        }),
        // same profile without `require_signed_request_object`; `x509_hash`
        // alone must cause the authz request to be signed
        'no-signed-flag': _createClientProfile({
          protocolName: 'OID4VP-no-signed-flag',
          responseMode: 'dc_api.jwt',
          leafDnsName, x5c, clientIdHash, requireSigned: false,
          signAuthorizationRequestRefId, authorizationRequestPrivateKeyJwk
        })
      }
    }
  };
  //console.dir(templateObject, {colors: true, depth: Infinity});
  return JSON.stringify(templateObject, null, 2);
}
