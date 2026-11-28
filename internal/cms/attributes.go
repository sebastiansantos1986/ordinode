package cms

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

// PrintableStringAttribute builds an attribute whose value is a
// PrintableString (SCEP messageType, pkiStatus, failInfo, transactionID).
func PrintableStringAttribute(oid asn1.ObjectIdentifier, s string) (Attribute, error) {
	b, err := asn1.MarshalWithParams(s, "printable")
	if err != nil {
		return Attribute{}, fmt.Errorf("cms: attribute %v: %w", oid, err)
	}
	return Attribute{Type: oid, Value: asn1.RawValue{FullBytes: b}}, nil
}

// OctetStringAttribute builds an attribute whose value is an OCTET STRING
// (SCEP senderNonce, recipientNonce).
func OctetStringAttribute(oid asn1.ObjectIdentifier, b []byte) Attribute {
	return Attribute{Type: oid, Value: asn1.RawValue{FullBytes: tlv(0x04, b)}}
}

// AttributeString decodes a string-typed attribute value (PrintableString,
// UTF8String, IA5String, ...).
func AttributeString(v asn1.RawValue) (string, error) {
	if v.Class != asn1.ClassUniversal || v.IsCompound {
		return "", errors.New("cms: attribute value is not a string")
	}
	switch v.Tag {
	case asn1.TagPrintableString, asn1.TagUTF8String, asn1.TagIA5String, asn1.TagT61String, 26 /* VisibleString */ :
		return string(v.Bytes), nil
	}
	return "", fmt.Errorf("cms: attribute value has tag %d, not a string", v.Tag)
}

// AttributeOctets decodes an OCTET STRING attribute value.
func AttributeOctets(v asn1.RawValue) ([]byte, error) {
	if v.Class != asn1.ClassUniversal || v.Tag != asn1.TagOctetString || v.IsCompound {
		return nil, errors.New("cms: attribute value is not an OCTET STRING")
	}
	return v.Bytes, nil
}
