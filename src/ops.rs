//! Operation metadata layered on the recovered route table.
//!
//! `routes.rs` records only what the bundle proves. This module adds the
//! optional query keys and body shapes that the client code actually uses,
//! separating two cases that must not be confused:
//!
//! * `Body::Fixed` — the client builds the JSON object itself, so every key is
//!   a literal in the bundle and listed here.
//! * `Body::CallerObject` — the client forwards `JSON.stringify(a0)` unchanged,
//!   so the shape comes from the *caller*. The CLI accepts any JSON object and
//!   documents that the server validates it; no key is invented here.
//!
//! Nothing outside these lists is exposed as a named parameter.

use crate::routes::Route;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// No request body.
    None,
    /// The client constructs the object; these keys are literals it sets.
    Fixed(&'static [&'static str]),
    /// The client forwards a caller-supplied object; send a raw JSON object.
    CallerObject,
}

/// Optional query keys recovered from the client's `URLSearchParams` usage.
pub fn query_keys(op: &str) -> &'static [&'static str] {
    match op {
        "fetchMarkets" => &[
            "phase",
            "interestId",
            "limit",
            "cursor",
            "feed",
            "sort",
            "search",
        ],
        "fetchMarketTrades" => &["limit", "cursor"],
        "fetchMarketCommentsPage" => &["limit", "cursor"],
        "fetchMarketActivityPage" => &["limit", "cursor", "types"],
        "fetchMarketChart" => &["tf"],
        "fetchMarketScreenBundle" => &["tf"],
        "fetchMarketScreenAuxiliary" => &["tf"],
        "fetchRelatedMarkets" => &["limit"],
        "fetchMePortfolioHistory" => &["tab", "search", "sort", "limit", "cursor"],
        "fetchUserPortfolioHistory" => &["tab", "search", "sort", "limit", "cursor"],
        "fetchMeTradeHistory" => &["limit", "cursor", "status"],
        "fetchMeNotifications" => &["limit", "cursor", "type"],
        "fetchEraberuPayHistory" => &["limit", "cursor"],
        "fetchCoinHistory" => &["limit", "cursor"],
        "fetchBalanceHistory" => &["tf"],
        "fetchUserBalanceHistory" => &["tf"],
        "fetchGlobalChatMessagesPage" => &["limit", "cursor"],
        "fetchFollowers" => &["limit", "cursor"],
        "fetchFollowing" => &["limit", "cursor"],
        "fetchTopTraders" => &["period", "limit", "offset"],
        "fetchRisingMarkets" => &["period", "limit", "offset"],
        "fetchRecentComments" => &["limit", "offset"],
        "fetchRecentTrades" => &["limit", "offset"],
        "fetchWorldCupFixtures" => &["stage", "groupLabel"],
        "fetchLiveMoments" => &["limit"],
        "getProviderRewards" => &["source", "since"],
        "fetchTeams" => &["league"],
        "checkReferralCodeAvailability" => &["code"],
        "validateReferralCode" => &["code"],
        "claimAdReward" => &["source"],
        "fetchLossGachaStatus" => &["marketId"],
        _ => &[],
    }
}

/// Request body shape per operation, grounded in the client code.
pub fn body(op: &str) -> Body {
    use Body::*;
    match op {
        // The client builds these objects key by key.
        "submitTradeBuy" => Fixed(&["marketId", "positionIndex", "pointAmount"]),
        "submitTradeSell" => Fixed(&["marketId", "positionIndex", "shares"]),
        "issueSettlementAdTicket" => Fixed(&["marketId", "positionIndex"]),
        "claimSettlement" => Fixed(&["marketId", "positionIndex", "receiveAsCoin", "ticketId"]),
        "claimSettlementSplit" => Fixed(&["marketId", "coinRatio", "ticketId"]),
        "claimSettlementLossBonus" => Fixed(&["marketId", "positionIndex", "rewardType"]), // measured at the settlement UI call site
        "issueLossGachaAdTicket" => Fixed(&["marketId"]),
        "claimLossGacha" => Fixed(&["marketId"]),
        "createWalkingChallengeEntry" => Fixed(&["stakePoints", "roundStartsAt", "platform"]),
        "syncWalkingChallengeSteps" => Fixed(&["entryId", "days"]), // days[] items: dayIndex, steps, sourceMetadata
        "addWalkingChallengeStake" => Fixed(&["addPoints"]),
        "executeEraberuPayExchange" => Fixed(&["category", "amount"]),
        "resendEraberuPayGift" => Fixed(&["email"]),
        "postMarketComment" => Fixed(&["body"]),
        "editComment" => Fixed(&["body"]),
        "reportComment" => Fixed(&["reason", "description"]),
        "reportProfile" => Fixed(&["reason", "description"]),
        "reportGlobalChatMessage" => Fixed(&["reason", "description"]),
        "postGlobalChatMessage" => Fixed(&["body"]),
        "markNotificationsRead" => Fixed(&["notificationIds"]),
        "updateReferralCode" => Fixed(&["code"]),
        "redeemCoupon" => Fixed(&["code"]),
        "sendPhoneVerification" => Fixed(&["phoneNumber"]),
        "checkPhoneVerification" => Fixed(&["phoneNumber", "code"]),

        // The client forwards the caller's object unchanged.
        "fetchTradeQuote" => CallerObject,
        "updateMeProfile" => CallerObject,
        "submitMarketProposal" => CallerObject,
        "updateNotificationPreferences" => CallerObject,
        "saveMyWcBracket" => CallerObject,
        "enterMyWcBracket" => CallerObject,
        "upsertAdjustAttribution" => CallerObject,
        "submitOnboarding" => CallerObject,
        "saveOnboardingQuestionSelections" => CallerObject,
        "reportOnboardingQuestionsReached" => CallerObject,

        _ => None,
    }
}

/// Operation groups used by `--help` and by MCP tool descriptions.
pub fn group(op: &str) -> &'static str {
    const WRITE_PREFIXES: &[&str] = &[
        "claim", "submit", "issue", "create", "update", "save", "enter", "execute", "cancel",
        "add", "sync", "mark", "resend", "redeem", "follow", "unfollow", "block", "unblock",
        "like", "unlike", "edit", "delete", "post", "report", "send", "check", "notify", "upsert",
    ];
    if op.starts_with("fetch") || op.starts_with("get") {
        return "read";
    }
    if WRITE_PREFIXES.iter().any(|p| op.starts_with(p)) {
        return "write";
    }
    "other"
}

/// Names of the `{hole}` parameters a template requires.
pub fn required_params(route: &Route) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut rest = route.template;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else { break };
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::ROUTES;

    #[test]
    fn group_is_always_classified() {
        for r in ROUTES {
            let g = group(r.op);
            assert!(matches!(g, "read" | "write" | "other"), "{} => {g}", r.op);
        }
    }

    #[test]
    fn bodyless_writes_are_the_ones_the_client_sends_empty() {
        // The client emits no body for these; a regression that starts sending
        // an object would show up here.
        for op in [
            "notifyMissionFollowOpened",
            "claimLoginStreak",
            "claimMission",
            "claimMissionBonus",
            "claimCampaignResult",
            "markAllNotificationsRead",
            "cancelWalkingChallengeEntry",
            "followUser",
            "unfollowUser",
            "blockUser",
            "unblockUser",
            "likeComment",
            "unlikeComment",
            "deleteComment",
        ] {
            assert_eq!(body(op), Body::None, "{op} should take no body");
        }
    }

    #[test]
    fn caller_object_bodies_match_the_forwarding_call_sites() {
        for op in [
            "fetchTradeQuote",
            "updateMeProfile",
            "submitMarketProposal",
            "updateNotificationPreferences",
            "saveMyWcBracket",
            "enterMyWcBracket",
            "submitOnboarding",
            "saveOnboardingQuestionSelections",
            "reportOnboardingQuestionsReached",
            "upsertAdjustAttribution",
        ] {
            assert_eq!(body(op), Body::CallerObject, "{op}");
        }
    }

    #[test]
    fn required_params_come_from_template() {
        let route = crate::routes::find("fetchMarket").unwrap();
        assert_eq!(required_params(route), vec!["marketId"]);
    }

    #[test]
    fn fixed_bodies_are_not_empty() {
        for r in ROUTES {
            if let Body::Fixed(keys) = body(r.op) {
                assert!(!keys.is_empty(), "{}", r.op);
            }
        }
    }
}
