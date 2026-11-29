//! Route table recovered from the shipped application bundle.
//!
//! Every entry here corresponds to one literal path template found in the
//! decompiled bundle, with the method literal stored next to it, and a measured
//! unauthenticated status measured against the live service.
//!
//! `evidence` names the decompiled line and the measured status so a reader can
//! re-derive the entry without trusting this table.

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// Reachable with no credential (measured 200).
    Public,
    /// Route exists and answers 401 without a valid token.
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    /// No state changes.
    Read,
    /// Changes state, consumes points/coins, or grants a reward.
    Write,
}

#[derive(Debug, Clone, Copy)]
pub struct Route {
    /// Stable CLI/MCP operation name (the client's own exported name).
    pub op: &'static str,
    pub method: &'static str,
    /// Path template; `{name}` marks a caller-supplied segment or query value.
    pub template: &'static str,
    pub auth: Auth,
    pub risk: Risk,
    /// Measured unauthenticated status.
    pub unauth_status: u16,
    /// Where the template was observed.
    pub evidence: &'static str,
}

const fn r(
    op: &'static str,
    method: &'static str,
    template: &'static str,
    auth: Auth,
    risk: Risk,
    unauth_status: u16,
    evidence: &'static str,
) -> Route {
    Route {
        op,
        method,
        template,
        auth,
        risk,
        unauth_status,
        evidence,
    }
}

/// Ordered exactly as the client module declares them where possible.
pub static ROUTES: &[Route] = &[
    // ---- onboarding ----------------------------------------------------
    r(
        "fetchOnboardingQuestionnaire",
        "GET",
        "/onboarding",
        Auth::User,
        Risk::Read,
        500,
        "api module L964949; probe 500",
    ),
    r(
        "submitOnboarding",
        "POST",
        "/onboarding",
        Auth::User,
        Risk::Write,
        401,
        "api module L965164; probe 401",
    ),
    r(
        "reportOnboardingQuestionsReached",
        "POST",
        "/onboarding/questions/reached",
        Auth::User,
        Risk::Write,
        401,
        "api module L965003; probe 401",
    ),
    r(
        "saveOnboardingQuestionSelections",
        "PATCH",
        "/onboarding/questions/selections",
        Auth::User,
        Risk::Write,
        401,
        "api module L965059; probe 401",
    ),
    r(
        "validateReferralCode",
        "GET",
        "/onboarding/validate-referral",
        Auth::User,
        Risk::Read,
        401,
        "api module L965087; measured PATCH 404 => GET only",
    ),
    // ---- profile -------------------------------------------------------
    r(
        "fetchMeProfile",
        "GET",
        "/me/profile",
        Auth::User,
        Risk::Read,
        401,
        "api module L965210; probe 401",
    ),
    r(
        "updateMeProfile",
        "PATCH",
        "/me/profile",
        Auth::User,
        Risk::Write,
        401,
        "api module L965321; probe 401",
    ),
    r(
        "deleteMeAccount",
        "DELETE",
        "/me/account",
        Auth::User,
        Risk::Write,
        401,
        "api module L978322; probe 401",
    ),
    r(
        "fetchMeBalances",
        "GET",
        "/me/balances",
        Auth::User,
        Risk::Read,
        401,
        "api module L966904; probe 401",
    ),
    r(
        "fetchBalanceHistory",
        "GET",
        "/me/balance-history",
        Auth::User,
        Risk::Read,
        401,
        "api module L978350; probe 401",
    ),
    r(
        "fetchCoinHistory",
        "GET",
        "/me/coin-history",
        Auth::User,
        Risk::Read,
        401,
        "api module L975835; probe 401",
    ),
    r(
        "fetchMePortfolio",
        "GET",
        "/me/portfolio",
        Auth::User,
        Risk::Read,
        401,
        "api module L968522; probe 401",
    ),
    r(
        "fetchMePortfolioHistory",
        "GET",
        "/me/portfolio/history",
        Auth::User,
        Risk::Read,
        401,
        "api module L968790; probe 401",
    ),
    r(
        "fetchMeTradeHistory",
        "GET",
        "/me/trades",
        Auth::User,
        Risk::Read,
        401,
        "api module L969277; probe 401",
    ),
    r(
        "fetchMyMarketPositions",
        "GET",
        "/me/markets/{marketId}/positions",
        Auth::User,
        Risk::Read,
        401,
        "api module L969070; probe 401",
    ),
    r(
        "fetchUserPortfolio",
        "GET",
        "/users/{userId}/portfolio",
        Auth::User,
        Risk::Read,
        401,
        "api module L969151; probe 401",
    ),
    r(
        "fetchUserPortfolioHistory",
        "GET",
        "/users/{userId}/portfolio/history",
        Auth::User,
        Risk::Read,
        401,
        "api module L968921; probe 401",
    ),
    r(
        "fetchUserBalanceHistory",
        "GET",
        "/users/{userId}/balance-history",
        Auth::User,
        Risk::Read,
        401,
        "api module L978427; probe 401",
    ),
    r(
        "fetchUserProfile",
        "GET",
        "/users/{userId}",
        Auth::User,
        Risk::Read,
        404,
        "api module L977523; probe 404 (unknown id)",
    ),
    r(
        "fetchUsersSearch",
        "GET",
        "/users/search",
        Auth::User,
        Risk::Read,
        401,
        "api module L977715; probe 401",
    ),
    r(
        "getProviderRewards",
        "GET",
        "/me/provider-rewards",
        Auth::User,
        Risk::Read,
        401,
        "api module L978508; probe 401",
    ),
    // ---- notifications -------------------------------------------------
    r(
        "fetchMeNotifications",
        "GET",
        "/me/notifications",
        Auth::User,
        Risk::Read,
        401,
        "api module L974624; probe 401",
    ),
    r(
        "fetchUnreadCount",
        "GET",
        "/me/notifications/unread-count",
        Auth::User,
        Risk::Read,
        401,
        "api module L974747; probe 401",
    ),
    r(
        "markNotificationsRead",
        "POST",
        "/me/notifications/read",
        Auth::User,
        Risk::Write,
        401,
        "api module L974808; probe 401",
    ),
    r(
        "markAllNotificationsRead",
        "POST",
        "/me/notifications/read-all",
        Auth::User,
        Risk::Write,
        401,
        "api module L974865; probe 401",
    ),
    r(
        "fetchNotificationPreferences",
        "GET",
        "/me/notification-preferences",
        Auth::User,
        Risk::Read,
        401,
        "api module L975105; probe 401",
    ),
    r(
        "updateNotificationPreferences",
        "PUT",
        "/me/notification-preferences",
        Auth::User,
        Risk::Write,
        401,
        "api module L975159; probe 401",
    ),
    // ---- login streak / missions ---------------------------------------
    r(
        "fetchLoginStreak",
        "GET",
        "/me/login-streak",
        Auth::User,
        Risk::Read,
        401,
        "api module L970020; probe 401",
    ),
    r(
        "claimLoginStreak",
        "POST",
        "/me/login-streak/claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L970112; probe 401",
    ),
    r(
        "claimLoginStreakVideoBonus",
        "POST",
        "/me/login-streak/bonus-claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L970178; probe 401",
    ),
    r(
        "fetchMeMissions",
        "GET",
        "/me/missions",
        Auth::User,
        Risk::Read,
        401,
        "api module L969400; probe 401",
    ),
    r(
        "claimMission",
        "POST",
        "/me/missions/{slug}/claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L969606; probe 401",
    ),
    r(
        "claimMissionBonus",
        "POST",
        "/me/missions/{slug}/bonus-claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L969915; probe 401",
    ),
    r(
        "notifyMissionFollowOpened",
        "POST",
        "/me/missions/{slug}/follow-opened",
        Auth::User,
        Risk::Write,
        401,
        "api module L969703; probe 401",
    ),
    r(
        "fetchCampaignResults",
        "GET",
        "/me/campaign-results",
        Auth::User,
        Risk::Read,
        401,
        "api module L968590; probe 401",
    ),
    r(
        "claimCampaignResult",
        "POST",
        "/me/campaign-results/{resultId}/claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L968701; probe 401",
    ),
    // ---- ad-gated rewards ----------------------------------------------
    r(
        "claimAdReward",
        "POST",
        "/me/ad-rewards/claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L969838; probe 401",
    ),
    r(
        "fetchLossGachaStatus",
        "GET",
        "/me/loss-gacha/status",
        Auth::User,
        Risk::Read,
        401,
        "api module L970592; probe 401",
    ),
    r(
        "issueLossGachaAdTicket",
        "POST",
        "/me/loss-gacha/ticket",
        Auth::User,
        Risk::Write,
        401,
        "api module L970756; probe 401",
    ),
    r(
        "claimLossGacha",
        "POST",
        "/me/loss-gacha/claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L970841; probe 401",
    ),
    r(
        "issueSettlementAdTicket",
        "POST",
        "/settlements/ad-ticket",
        Auth::User,
        Risk::Write,
        401,
        "api module L970305; probe 401",
    ),
    r(
        "claimSettlement",
        "POST",
        "/settlements/claim",
        Auth::User,
        Risk::Write,
        401,
        "api module L970374; probe 401",
    ),
    r(
        "claimSettlementSplit",
        "POST",
        "/settlements/claim-split",
        Auth::User,
        Risk::Write,
        401,
        "api module L970940; probe 401",
    ),
    r(
        "claimSettlementLossBonus",
        "POST",
        "/settlements/loss-bonus",
        Auth::User,
        Risk::Write,
        401,
        "api module L970539; probe 401",
    ),
    // ---- trading -------------------------------------------------------
    r(
        "fetchTradeQuote",
        "POST",
        "/trades/quote",
        Auth::User,
        Risk::Read,
        401,
        "api module L969576; probe 401 (no server mutation)",
    ),
    r(
        "submitTradeBuy",
        "POST",
        "/trades/buy",
        Auth::User,
        Risk::Write,
        401,
        "api module L969468; probe 401",
    ),
    r(
        "submitTradeSell",
        "POST",
        "/trades/sell",
        Auth::User,
        Risk::Write,
        401,
        "api module L969522; probe 401",
    ),
    // ---- referral / phone ----------------------------------------------
    r(
        "fetchReferralCode",
        "GET",
        "/me/referral-code",
        Auth::User,
        Risk::Read,
        401,
        "api module L976249; probe 401",
    ),
    r(
        "updateReferralCode",
        "PUT",
        "/me/referral-code",
        Auth::User,
        Risk::Write,
        400,
        "api module L976425; probe 400 validation",
    ),
    r(
        "fetchReferralStats",
        "GET",
        "/me/referral-stats",
        Auth::User,
        Risk::Read,
        401,
        "api module L976048; probe 401",
    ),
    r(
        "checkReferralCodeAvailability",
        "GET",
        "/me/referral-code/availability",
        Auth::User,
        Risk::Read,
        401,
        "api module L976330; probe 401",
    ),
    r(
        "sendPhoneVerification",
        "POST",
        "/me/phone-verification/send",
        Auth::User,
        Risk::Write,
        401,
        "api module L976509; probe 401",
    ),
    r(
        "checkPhoneVerification",
        "POST",
        "/me/phone-verification/check",
        Auth::User,
        Risk::Write,
        401,
        "api module L976577; probe 401",
    ),
    // ---- world cup bracket ---------------------------------------------
    r(
        "fetchMyWcBracket",
        "GET",
        "/me/wc-bracket",
        Auth::User,
        Risk::Read,
        401,
        "api module L980908; probe 401",
    ),
    r(
        "saveMyWcBracket",
        "PUT",
        "/me/wc-bracket",
        Auth::User,
        Risk::Write,
        401,
        "api module L980995; probe 401",
    ),
    r(
        "enterMyWcBracket",
        "POST",
        "/me/wc-bracket/entry",
        Auth::User,
        Risk::Write,
        401,
        "api module L981084; probe 401",
    ),
    // ---- coupons / points exchange --------------------------------------
    r(
        "redeemCoupon",
        "POST",
        "/me/coupons/redeem",
        Auth::User,
        Risk::Write,
        401,
        "api module L966960; probe 401",
    ),
    r(
        "executeEraberuPayExchange",
        "POST",
        "/me/eraberu-pay/exchange",
        Auth::User,
        Risk::Write,
        401,
        "api module L975325; probe 401",
    ),
    r(
        "fetchEraberuPayHistory",
        "GET",
        "/me/eraberu-pay/history",
        Auth::User,
        Risk::Read,
        401,
        "api module L975432; probe 401",
    ),
    r(
        "resendEraberuPayGift",
        "POST",
        "/me/eraberu-pay/exchanges/{exchangeId}/resend",
        Auth::User,
        Risk::Write,
        401,
        "api module L975529; probe 404 (unknown id)",
    ),
    r(
        "fetchEraberuPayRate",
        "GET",
        "/eraberu-pay/rate",
        Auth::Public,
        Risk::Read,
        200,
        "api module L975373; probe 200",
    ),
    // ---- walking challenge ----------------------------------------------
    r(
        "fetchWalkingChallengeStatus",
        "GET",
        "/walking-challenge/status",
        Auth::User,
        Risk::Read,
        401,
        "api module L981811; probe 401",
    ),
    r(
        "createWalkingChallengeEntry",
        "POST",
        "/walking-challenge/entries",
        Auth::User,
        Risk::Write,
        401,
        "api module L981870; probe 401",
    ),
    r(
        "syncWalkingChallengeSteps",
        "PUT",
        "/walking-challenge/steps",
        Auth::User,
        Risk::Write,
        401,
        "api module L981922; probe 401",
    ),
    r(
        "fetchWalkingChallengeHistory",
        "GET",
        "/walking-challenge/history",
        Auth::User,
        Risk::Read,
        401,
        "api module L982083; probe 401",
    ),
    r(
        "cancelWalkingChallengeEntry",
        "POST",
        "/walking-challenge/entries/{entryId}/cancel",
        Auth::User,
        Risk::Write,
        401,
        "api module L981950; probe 401",
    ),
    r(
        "addWalkingChallengeStake",
        "POST",
        "/walking-challenge/entries/{entryId}/add-stake",
        Auth::User,
        Risk::Write,
        401,
        "api module L982004; probe 401",
    ),
    // ---- comments / social ---------------------------------------------
    r(
        "postMarketComment",
        "POST",
        "/markets/{marketId}/comments",
        Auth::User,
        Risk::Write,
        401,
        "api module L967715; probe 401",
    ),
    r(
        "fetchMarketCommentsPage",
        "GET",
        "/markets/{marketId}/comments",
        Auth::User,
        Risk::Read,
        401,
        "api module L967158; probe 401",
    ),
    r(
        "editComment",
        "PUT",
        "/comments/{commentId}",
        Auth::User,
        Risk::Write,
        401,
        "api module L967810; probe 401",
    ),
    r(
        "deleteComment",
        "DELETE",
        "/comments/{commentId}",
        Auth::User,
        Risk::Write,
        401,
        "api module L967896; probe 401",
    ),
    r(
        "likeComment",
        "POST",
        "/comments/{commentId}/likes",
        Auth::User,
        Risk::Write,
        401,
        "api module L967960; probe 401",
    ),
    r(
        "unlikeComment",
        "DELETE",
        "/comments/{commentId}/likes",
        Auth::User,
        Risk::Write,
        401,
        "api module L968027; probe 401",
    ),
    r(
        "reportComment",
        "POST",
        "/comments/{commentId}/report",
        Auth::User,
        Risk::Write,
        401,
        "api module L976625; probe 401",
    ),
    r(
        "reportProfile",
        "POST",
        "/users/{userId}/report",
        Auth::User,
        Risk::Write,
        401,
        "api module L978243; probe 401",
    ),
    r(
        "reportGlobalChatMessage",
        "POST",
        "/global-chat/messages/{messageId}/report",
        Auth::User,
        Risk::Write,
        401,
        "api module L968430; probe 401",
    ),
    r(
        "blockUser",
        "POST",
        "/users/{userId}/block",
        Auth::User,
        Risk::Write,
        401,
        "api module L976686; probe 401",
    ),
    r(
        "unblockUser",
        "DELETE",
        "/users/{userId}/block",
        Auth::User,
        Risk::Write,
        401,
        "api module L976738; probe 401",
    ),
    r(
        "fetchBlockedUsers",
        "GET",
        "/me/blocked-users",
        Auth::User,
        Risk::Read,
        401,
        "api module L976805; probe 401",
    ),
    r(
        "followUser",
        "POST",
        "/users/{userId}/follow",
        Auth::User,
        Risk::Write,
        401,
        "api module L976876; probe 401",
    ),
    r(
        "unfollowUser",
        "DELETE",
        "/users/{userId}/follow",
        Auth::User,
        Risk::Write,
        401,
        "api module L976930; probe 401",
    ),
    r(
        "fetchFollowStatus",
        "GET",
        "/users/{userId}/follow-status",
        Auth::User,
        Risk::Read,
        404,
        "api module L976984; probe 404 (unknown id)",
    ),
    r(
        "fetchTeams",
        "GET",
        "/teams",
        Auth::User,
        Risk::Read,
        401,
        "api module L977239; probe 401",
    ),
    r(
        "followTeam",
        "POST",
        "/teams/{teamId}/follow",
        Auth::User,
        Risk::Write,
        401,
        "api module L977310; probe 401",
    ),
    r(
        "unfollowTeam",
        "DELETE",
        "/teams/{teamId}/follow",
        Auth::User,
        Risk::Write,
        401,
        "api module L977364; probe 401",
    ),
    r(
        "fetchUserTeamFollows",
        "GET",
        "/users/{userId}/team-follows",
        Auth::User,
        Risk::Read,
        500,
        "api module L977418; probe 500 (unknown id)",
    ),
    // ---- market detail -------------------------------------------------
    r(
        "fetchMarkets",
        "GET",
        "/markets",
        Auth::Public,
        Risk::Read,
        200,
        "api module L965526; probe 200",
    ),
    r(
        "fetchMarket",
        "GET",
        "/markets/{marketId}",
        Auth::Public,
        Risk::Read,
        200,
        "api module L966231; probe 200",
    ),
    r(
        "fetchRelatedMarkets",
        "GET",
        "/markets/{marketId}/related",
        Auth::Public,
        Risk::Read,
        200,
        "api module L966297; probe 200",
    ),
    r(
        "fetchMarketChart",
        "GET",
        "/markets/{marketId}/chart",
        Auth::Public,
        Risk::Read,
        200,
        "api module L966395; probe 200",
    ),
    r(
        "fetchMarketScreenBundle",
        "GET",
        "/markets/{marketId}/screen-bundle",
        Auth::User,
        Risk::Read,
        401,
        "api module L966496; probe 401",
    ),
    r(
        "fetchMarketScreenAuxiliary",
        "GET",
        "/markets/{marketId}/screen-auxiliary",
        Auth::User,
        Risk::Read,
        401,
        "api module L966658; probe 401",
    ),
    r(
        "fetchMarketTrades",
        "GET",
        "/markets/{marketId}/trades",
        Auth::User,
        Risk::Read,
        401,
        "api module L967007; probe 401",
    ),
    r(
        "fetchMarketActivityPage",
        "GET",
        "/markets/{marketId}/activity",
        Auth::User,
        Risk::Read,
        401,
        "api module L967405; probe 401",
    ),
    r(
        "fetchMarketVoters",
        "GET",
        "/markets/{marketId}/voters",
        Auth::User,
        Risk::Read,
        401,
        "api module L967561; probe 401",
    ),
    // ---- global chat ---------------------------------------------------
    r(
        "fetchGlobalChatMessagesPage",
        "GET",
        "/global-chat/messages",
        Auth::User,
        Risk::Read,
        401,
        "api module L968094; probe 401",
    ),
    r(
        "fetchGlobalChatMentionSuggestions",
        "GET",
        "/global-chat/mention-suggestions",
        Auth::User,
        Risk::Read,
        401,
        "api module L978071; probe 401",
    ),
    r(
        "postGlobalChatMessage",
        "POST",
        "/global-chat/messages",
        Auth::User,
        Risk::Write,
        401,
        "api module L968266; probe 401",
    ),
    r(
        "likeGlobalChatMessage",
        "POST",
        "/global-chat/messages/{messageId}/likes",
        Auth::User,
        Risk::Write,
        401,
        "api module L968296; probe 401",
    ),
    r(
        "unlikeGlobalChatMessage",
        "DELETE",
        "/global-chat/messages/{messageId}/likes",
        Auth::User,
        Risk::Write,
        401,
        "api module L968363; probe 401",
    ),
    // ---- discovery -----------------------------------------------------
    r(
        "fetchHomeTabs",
        "GET",
        "/home-tabs",
        Auth::Public,
        Risk::Read,
        200,
        "api module L965718; probe 200",
    ),
    r(
        "fetchHomeSections",
        "GET",
        "/home-sections",
        Auth::Public,
        Risk::Read,
        200,
        "api module L965963; probe 200",
    ),
    r(
        "fetchSearchSections",
        "GET",
        "/search/sections",
        Auth::Public,
        Risk::Read,
        200,
        "api module L980228; probe 200",
    ),
    r(
        "fetchCampaignBanners",
        "GET",
        "/campaign-banners",
        Auth::Public,
        Risk::Read,
        200,
        "api module L966097; probe 200",
    ),
    r(
        "fetchSubcategories",
        "GET",
        "/interests/{interestId}/subcategories",
        Auth::User,
        Risk::Read,
        401,
        "api module L965830; probe 401",
    ),
    r(
        "upsertAdjustAttribution",
        "POST",
        "/adjust-attribution",
        Auth::User,
        Risk::Write,
        401,
        "api module L965440; probe 401",
    ),
    // ---- leaderboards / social feed ------------------------------------
    r(
        "fetchTopTraders",
        "GET",
        "/leaderboard/traders",
        Auth::Public,
        Risk::Read,
        200,
        "api module L978908; probe 200",
    ),
    r(
        "fetchRisingMarkets",
        "GET",
        "/leaderboard/rising-markets",
        Auth::Public,
        Risk::Read,
        200,
        "api module L980330; probe 200",
    ),
    r(
        "fetchRecentComments",
        "GET",
        "/leaderboard/recent-comments",
        Auth::Public,
        Risk::Read,
        200,
        "api module L979175; probe 200",
    ),
    r(
        "fetchRecentTrades",
        "GET",
        "/leaderboard/recent-trades",
        Auth::Public,
        Risk::Read,
        200,
        "api module L979721; probe 200",
    ),
    r(
        "fetchFollowedTimeline",
        "GET",
        "/timeline/followed-trades",
        Auth::User,
        Risk::Read,
        401,
        "api module L980095; probe 401",
    ),
    r(
        "fetchLiveMoments",
        "GET",
        "/live-moments",
        Auth::User,
        Risk::Read,
        401,
        "api module L978825; probe 401",
    ),
    // ---- world cup -----------------------------------------------------
    r(
        "fetchWorldCupFixtures",
        "GET",
        "/worldcup/fixtures",
        Auth::Public,
        Risk::Read,
        200,
        "api module L980593; probe 200",
    ),
    r(
        "fetchWorldCupStandings",
        "GET",
        "/worldcup/standings",
        Auth::Public,
        Risk::Read,
        200,
        "api module L980742; probe 200",
    ),
    r(
        "fetchWorldCupBracket",
        "GET",
        "/worldcup/bracket",
        Auth::Public,
        Risk::Read,
        200,
        "api module L980825; probe 200",
    ),
    r(
        "fetchWorldCupConfirmedSlots",
        "GET",
        "/worldcup/confirmed-slots",
        Auth::Public,
        Risk::Read,
        200,
        "api module L981489; probe 200",
    ),
    r(
        "fetchUserWcBracketRaw",
        "GET",
        "/users/{userId}/wc-bracket",
        Auth::User,
        Risk::Read,
        400,
        "api module L981159; probe 400 uuid validation",
    ),
    // ---- content -------------------------------------------------------
    r(
        "fetchFaqs",
        "GET",
        "/faqs",
        Auth::Public,
        Risk::Read,
        200,
        "api module L981606; probe 200",
    ),
    r(
        "fetchSafety",
        "GET",
        "/safety",
        Auth::Public,
        Risk::Read,
        200,
        "api module L981727; probe 200",
    ),
    r(
        "fetchAssetCurrentPrice",
        "GET",
        "/prices/{assetType}",
        Auth::Public,
        Risk::Read,
        200,
        "api module L978727; probe 200 (BTC) / 400 (unknown)",
    ),
];

/// Look up a route by its CLI/MCP operation name.
pub fn find(op: &str) -> AppResult<&'static Route> {
    ROUTES
        .iter()
        .find(|r| r.op == op)
        .ok_or_else(|| AppError::usage(format!("unknown operation: {op}")))
}

/// Render a template with the supplied parameters, rejecting any unresolved
/// hole so a caller can never send a literal `{name}` to the server.
pub fn render(route: &Route, params: &[(String, String)]) -> AppResult<String> {
    let mut out = String::with_capacity(route.template.len());
    let mut rest = route.template;
    loop {
        match rest.find('{') {
            None => {
                out.push_str(rest);
                break;
            }
            Some(start) => {
                out.push_str(&rest[..start]);
                let after = &rest[start + 1..];
                let end = after.find('}').ok_or_else(|| {
                    AppError::usage(format!("unterminated hole in template: {}", route.template))
                })?;
                let name = &after[..end];
                let value = params
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
                    .ok_or_else(|| {
                        AppError::usage(format!("missing parameter `{name}` for {}", route.op))
                    })?;
                out.push_str(&crate::http::encode(&value));
                rest = &after[end + 1..];
            }
        }
    }
    if out.contains('{') || out.contains('}') {
        return Err(AppError::usage(format!(
            "unresolved parameter in rendered path for {}: {out}",
            route.op
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_route_has_a_unique_operation() {
        let mut seen = std::collections::HashSet::new();
        for r in ROUTES {
            assert!(seen.insert(r.op), "duplicate operation: {}", r.op);
        }
    }

    #[test]
    fn every_route_records_its_probe_status() {
        for r in ROUTES {
            assert!(
                [200, 400, 401, 404, 500].contains(&r.unauth_status),
                "{} has an unexpected status {}",
                r.op,
                r.unauth_status
            );
        }
    }

    #[test]
    fn render_substitutes_and_encodes() {
        let route = find("fetchMarket").unwrap();
        let out = render(route, &[("marketId".into(), "a/b c".into())]).unwrap();
        assert_eq!(out, "/markets/a%2Fb%20c");
    }

    #[test]
    fn render_rejects_missing_parameter() {
        let route = find("fetchMarket").unwrap();
        let err = render(route, &[]).unwrap_err();
        assert!(err.message.contains("marketId"));
    }

    #[test]
    fn public_routes_match_measured_status() {
        for r in ROUTES {
            if r.auth == Auth::Public {
                assert_eq!(r.unauth_status, 200, "{}", r.op);
            }
        }
    }
}
