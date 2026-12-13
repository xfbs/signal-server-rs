//! Protobuf request and response bodies, as used by the routes that the
//! reference implementation serves from its storage service.

use super::{ApiError, ApiResult};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use signal_proto::{Message, Name, has_unknown_fields};

/// Media type of protobuf requests and responses.
pub const PROTOBUF: &str = "application/x-protobuf";

/// A protobuf response with status 200.
pub fn protobuf(message: &impl Message) -> Response {
    protobuf_with(StatusCode::OK, message)
}

/// A protobuf response with the given status.
pub fn protobuf_with(status: StatusCode, message: &impl Message) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, PROTOBUF)],
        message.encode_to_vec(),
    )
        .into_response()
}

/// Decodes a protobuf request body, answering malformed bodies with 400.
pub fn decode<M: Message + Default>(body: &[u8]) -> ApiResult<M> {
    M::decode(body).map_err(|_| ApiError::bad_request())
}

/// Decodes a protobuf request body that must not contain unknown fields.
/// Such bodies get 422, since the server would ignore what the client asked
/// for.
pub fn decode_strict<M: Message + Name + Default>(body: &[u8]) -> ApiResult<M> {
    let message = decode(body)?;
    if has_unknown_fields::<M>(body) {
        return Err(ApiError::unprocessable());
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use signal_proto::signal::StorageManifest;

    #[test]
    fn decodes_bodies() {
        let manifest = StorageManifest {
            version: 1,
            value: vec![2],
        };
        let bytes = manifest.encode_to_vec();
        assert_eq!(decode_strict::<StorageManifest>(&bytes).unwrap(), manifest);

        let mut unknown = bytes.clone();
        unknown.extend_from_slice(&[0xC0, 0x3E, 0x01]);
        assert_eq!(decode::<StorageManifest>(&unknown).unwrap(), manifest);
        let error = decode_strict::<StorageManifest>(&unknown).unwrap_err();
        assert_eq!(error.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        let error = decode::<StorageManifest>(&[0xFF]).unwrap_err();
        assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn responses_have_content_type() {
        let response = protobuf(&StorageManifest::default());
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], PROTOBUF);
    }
}
