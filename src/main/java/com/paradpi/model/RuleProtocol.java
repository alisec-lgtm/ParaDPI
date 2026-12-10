package com.paradpi.model;

/** Protocol constraint used when matching a rule against a packet. */
public enum RuleProtocol {
    TCP, UDP, ANY;

    public boolean accepts(int ipProtocol) {
        switch (this) {
            case TCP: return ipProtocol == FlowKey.PROTO_TCP;
            case UDP: return ipProtocol == FlowKey.PROTO_UDP;
            default: return true;
        }
    }
}
