package com.paradpi.model;

/** The transport protocol a rule applies to. ANY matches both TCP and UDP. */
public enum RuleProtocol {
    TCP, UDP, ANY;

    /**
     * Returns true if a packet with the given IP protocol number passes this rule's
     * protocol constraint.
     *
     * @param ipProtocol 6 for TCP, 17 for UDP
     */
    public boolean accepts(int ipProtocol) {
        switch (this) {
            case TCP: return ipProtocol == FlowKey.PROTO_TCP;
            case UDP: return ipProtocol == FlowKey.PROTO_UDP;
            default:  return true; // ANY
        }
    }
}
