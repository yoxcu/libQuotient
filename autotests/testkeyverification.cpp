// SPDX-FileCopyrightText: 2022 Tobias Fella <fella@posteo.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "olm/sas.h"

#include <QSignalSpy>
#include <QTest>
#include <QtCore/QBuffer>
#include <QtCore/QDateTime>
#include <QtCore/QJsonDocument>

#include <Quotient/connection.h>
#include <Quotient/database.h>
#include <Quotient/syncdata.h>
#include <Quotient/e2ee/qolmaccount.h>
#include <Quotient/e2ee/cryptoutils.h>

using namespace Quotient;
using namespace std::chrono_literals;

namespace {
// An outgoing session that has sent its request, got a ready and sent its own start
KeyVerificationSession* sessionAfterOwnStart(Connection* connection, const QString& remoteUserId,
                                             const QString& remoteDeviceId,
                                             const QString& transactionId)
{
    auto session = connection->startKeyVerificationSession(remoteUserId, remoteDeviceId);
    session->sendRequest();
    session->handleEvent(KeyVerificationReadyEvent(transactionId, remoteDeviceId, { SasV1Method }));
    return session;
}

KeyVerificationAcceptEvent acceptEvent(const QString& transactionId)
{
    return KeyVerificationAcceptEvent(transactionId,
                                      QString::fromLatin1("commitment_TODO"_ba.toBase64()));
}

QJsonObject toDeviceEvent(const QString& type, const QString& sender, QJsonObject content)
{
    return QJsonObject{ { "type"_L1, type }, { "sender"_L1, sender }, { "content"_L1, content } };
}

// Feeds a sync response into the connection (Connection::onSyncSuccess() is protected)
struct SyncFeeder : Connection {
    static constexpr auto onSync = &SyncFeeder::onSyncSuccess;
};

void deliverToDevice(Connection* connection, const QJsonObject& event)
{
    SyncData data;
    data.parseJson(QJsonObject{
        { "to_device"_L1, QJsonObject{ { "events"_L1, QJsonArray{ event } } } },
        // Enough one-time keys, so the mock connection does not try to upload new ones
        { "device_one_time_keys_count"_L1, QJsonObject{ { SignedCurve25519Key, 1000 } } } });
    (connection->*SyncFeeder::onSync)(std::move(data), false);
}

// A mock connection of @carl:localhost (device id "") that knows its own devices AAA, BBB, CCC
Connection* connectionWithOwnDevices()
{
    auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
    // The database is shared by all mock connections of this user (and kept between runs)
    auto clear = connection->database()->prepareQuery(
        "DELETE FROM tracked_devices WHERE matrixId=:matrixId;"_L1);
    clear.bindValue(":matrixId"_L1, connection->userId());
    connection->database()->execute(clear);
    for (const auto& device : { "AAA"_L1, "BBB"_L1, "CCC"_L1 }) {
        auto query = connection->database()->prepareQuery(
            "INSERT INTO tracked_devices(matrixId, deviceId, selfVerified) VALUES(:matrixId, :deviceId, 1);"_L1);
        query.bindValue(":matrixId"_L1, connection->userId());
        query.bindValue(":deviceId"_L1, device);
        connection->database()->execute(query);
    }
    return connection;
}

// BaseJob::apiEndpoint() and requestData() are protected
struct EndpointPeek : BaseJob {
    static constexpr auto endpoint = &EndpointPeek::apiEndpoint;
    static constexpr auto data = &EndpointPeek::requestData;
};

// One to-device message as it went out: target, event type and content
struct SentToDevice {
    QString userId;
    QString deviceId;
    QString type;
    QJsonObject content;
};

// The messages of a sendToDevice request, once per request (the mock connection fails every
// request, each of its attempts emits requestFailed; the endpoint has a unique transaction id)
QList<SentToDevice> sentToDevice(BaseJob* job, QSet<QString>& seenEndpoints)
{
    const auto endpoint = QString::fromLatin1((job->*EndpointPeek::endpoint)());
    const auto* buffer = qobject_cast<QBuffer*>((job->*EndpointPeek::data)().source());
    if (!endpoint.contains("/sendToDevice/"_L1) || !buffer || seenEndpoints.contains(endpoint))
        return {};
    seenEndpoints.insert(endpoint);
    const auto type = endpoint.section(u'/', -2, -2);
    QList<SentToDevice> result;
    const auto messages = QJsonDocument::fromJson(buffer->data())["messages"_L1].toObject();
    for (auto user = messages.begin(); user != messages.end(); ++user) {
        const auto devices = user->toObject();
        for (auto it = devices.begin(); it != devices.end(); ++it)
            result.append({ user.key(), it.key(), type, it->toObject() });
    }
    return result;
}

QHash<QString, KeyVerificationSession*> sessionsByDevice(Connection* connection)
{
    QHash<QString, KeyVerificationSession*> result;
    for (auto* session : connection->findChildren<KeyVerificationSession*>())
        result.insert(session->remoteDeviceId(), session);
    return result;
}
} // namespace

class TestKeyVerificationSession : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void testOutgoing1()
    {
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        const auto transactionId = "other_transaction_id"_L1;
        auto session = connection->startKeyVerificationSession("@alice:localhost"_L1, "ABCDEF"_L1);
        session->sendRequest();
        QVERIFY(session->state() == KeyVerificationSession::WAITINGFORREADY);
        session->handleEvent(KeyVerificationReadyEvent(transactionId, "ABCDEF"_L1, {SasV1Method}));
        QVERIFY(session->state() == KeyVerificationSession::WAITINGFORACCEPT);
        session->handleEvent(KeyVerificationAcceptEvent(
            transactionId, QString::fromLatin1("commitment_TODO"_ba.toBase64())));
        QVERIFY(session->state() == KeyVerificationSession::WAITINGFORKEY);
        // Since we can't get the events sent by the session, we're limited by what we can test. This means that continuing here would force us to test
        // the exact same path as the other test, which is useless.
        // TODO: Test some other path once we're able to.
    }

    void testIncoming1()
    {
        auto userId = u"@bob:localhost"_s;
        auto deviceId = u"DEFABC"_s;
        const auto transactionId = "trans123action123id"_L1;
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        auto session = new KeyVerificationSession(userId, KeyVerificationRequestEvent(transactionId, deviceId, {SasV1Method}, QDateTime::currentDateTime()), connection, false);
        QVERIFY(session->state() == KeyVerificationSession::INCOMING);
        session->sendReady();
        QVERIFY(session->state() == KeyVerificationSession::WAITINGFORACCEPT);
        session->handleEvent(KeyVerificationStartEvent(transactionId, deviceId));
        QVERIFY(session->state() == KeyVerificationSession::ACCEPTED);
        auto account = new QOlmAccount(userId, deviceId);
        account->setupNewAccount();

        auto sas = olm_sas(new std::byte[olm_sas_size()]);
        const auto randomLength = olm_create_sas_random_length(sas);
        olm_create_sas(sas, getRandom(randomLength).data(), randomLength);
        auto keyBytes = byteArrayForOlm(olm_sas_pubkey_length(sas));
        olm_sas_get_pubkey(sas, keyBytes.data(), unsignedSize(keyBytes));
        session->handleEvent(KeyVerificationKeyEvent(transactionId, QString::fromLatin1(keyBytes)));
        QVERIFY(session->state() == KeyVerificationSession::WAITINGFORVERIFICATION);
        session->sendMac();
        QVERIFY(session->state() == KeyVerificationSession::WAITINGFORMAC);
        //TODO: Send and verify the mac once we have a way of getting the KeyVerificationKeyEvent sent by the session.
    }

    // Glare: both sides sent m.key.verification.start with the same method. The start from the
    // smaller user ID wins; for the same user the device IDs decide.
    void testGlareSameUserOwnStartWins()
    {
        // The mock connection's device id is "", smaller than any other device id
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        const auto transactionId = "glare_same_user"_L1;
        auto session = sessionAfterOwnStart(connection, connection->userId(), "ABCDEF"_L1,
                                            transactionId);
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORACCEPT);
        session->handleEvent(KeyVerificationStartEvent(transactionId, "ABCDEF"_L1));
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORACCEPT); // Theirs ignored
        // The other device accepts our start, as the spec tells it to: not unexpected
        session->handleEvent(acceptEvent(transactionId));
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORKEY);
    }

    void testGlareOtherUserOwnStartWins()
    {
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        const auto transactionId = "glare_larger_user"_L1;
        auto session = sessionAfterOwnStart(connection, "@dave:localhost"_L1, "ABCDEF"_L1,
                                            transactionId);
        session->handleEvent(KeyVerificationStartEvent(transactionId, "ABCDEF"_L1));
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORACCEPT);
        session->handleEvent(acceptEvent(transactionId));
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORKEY);
    }

    void testGlareOtherUserTheirStartWins()
    {
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        const auto transactionId = "glare_smaller_user"_L1;
        auto session = sessionAfterOwnStart(connection, "@alice:localhost"_L1, "ABCDEF"_L1,
                                            transactionId);
        session->handleEvent(KeyVerificationStartEvent(transactionId, "ABCDEF"_L1));
        QCOMPARE(session->state(), KeyVerificationSession::ACCEPTED); // Ours dropped, theirs accepted
        // The flow goes on with their start: their key comes next
        auto sas = olm_sas(new std::byte[olm_sas_size()]);
        const auto randomLength = olm_create_sas_random_length(sas);
        olm_create_sas(sas, getRandom(randomLength).data(), randomLength);
        auto keyBytes = byteArrayForOlm(olm_sas_pubkey_length(sas));
        olm_sas_get_pubkey(sas, keyBytes.data(), unsignedSize(keyBytes));
        session->handleEvent(KeyVerificationKeyEvent(transactionId, QString::fromLatin1(keyBytes)));
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORVERIFICATION);
    }

    void testGlareDifferentMethods()
    {
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        const auto transactionId = "glare_methods"_L1;
        auto session = sessionAfterOwnStart(connection, "@alice:localhost"_L1, "ABCDEF"_L1,
                                            transactionId);
        const auto theirStart = loadEvent<KeyVerificationStartEvent>(QJsonObject{
            { "type"_L1, KeyVerificationStartEvent::TypeId },
            { "content"_L1, QJsonObject{ { "transaction_id"_L1, transactionId },
                                         { "from_device"_L1, "ABCDEF"_L1 },
                                         { "method"_L1, "m.reciprocate.v1"_L1 } } } });
        QVERIFY(theirStart);
        session->handleEvent(*theirStart);
        QCOMPARE(session->state(), KeyVerificationSession::CANCELED);
        QCOMPARE(session->error(), KeyVerificationSession::UNEXPECTED_MESSAGE);
    }

    // "Verify this device": one request per own device
    void testSelfVerificationOtherDeviceCancels()
    {
        auto connection = connectionWithOwnDevices();
        QSignalSpy newSessionSpy(connection, &Connection::newKeyVerificationSession);
        connection->startSelfVerification();
        QCoreApplication::processEvents(); // The sessions send their requests
        auto sessions = sessionsByDevice(connection);
        QCOMPARE(sessions.size(), 3);
        for (auto* session : std::as_const(sessions))
            QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORREADY);

        // AAA gives up (here: a timeout). That must not end the requests to BBB and CCC.
        deliverToDevice(connection,
                        toDeviceEvent("m.key.verification.cancel"_L1, connection->userId(),
                                      { { "transaction_id"_L1, sessions["AAA"_L1]->transactionId() },
                                        { "code"_L1, "m.timeout"_L1 },
                                        { "reason"_L1, "test"_L1 } }));
        QCOMPARE(sessions["AAA"_L1]->state(), KeyVerificationSession::CANCELED);
        QCOMPARE(newSessionSpy.count(), 0);
        QCOMPARE(sessions["BBB"_L1]->state(), KeyVerificationSession::WAITINGFORREADY);
        QCOMPARE(sessions["CCC"_L1]->state(), KeyVerificationSession::WAITINGFORREADY);

        // AAA's session goes away; the next event must not touch it
        delete sessions.take("AAA"_L1);

        // BBB accepts: its session is handed out, CCC's request is cancelled with m.accepted
        deliverToDevice(connection,
                        toDeviceEvent("m.key.verification.ready"_L1, connection->userId(),
                                      { { "transaction_id"_L1, sessions["BBB"_L1]->transactionId() },
                                        { "from_device"_L1, "BBB"_L1 },
                                        { "methods"_L1, QJsonArray{ SasV1Method } } }));
        QCOMPARE(newSessionSpy.count(), 1);
        QCOMPARE(newSessionSpy.at(0).at(0).value<KeyVerificationSession*>(), sessions["BBB"_L1]);
        QCOMPARE(sessions["BBB"_L1]->state(), KeyVerificationSession::WAITINGFORACCEPT);
        QCOMPARE(sessions["CCC"_L1]->state(), KeyVerificationSession::CANCELED);
        QCOMPARE(sessions["CCC"_L1]->error(), KeyVerificationSession::SESSION_ACCEPTED);

        // A late ready from CCC is ignored and does not open a second session
        deliverToDevice(connection,
                        toDeviceEvent("m.key.verification.ready"_L1, connection->userId(),
                                      { { "transaction_id"_L1, sessions["CCC"_L1]->transactionId() },
                                        { "from_device"_L1, "CCC"_L1 },
                                        { "methods"_L1, QJsonArray{ SasV1Method } } }));
        QCOMPARE(newSessionSpy.count(), 1);
        QCOMPARE(sessions["BBB"_L1]->state(), KeyVerificationSession::WAITINGFORACCEPT);
    }

    void testSelfVerificationOtherDeviceDeclines()
    {
        auto connection = connectionWithOwnDevices();
        QSignalSpy newSessionSpy(connection, &Connection::newKeyVerificationSession);
        connection->startSelfVerification();
        QCoreApplication::processEvents();
        auto sessions = sessionsByDevice(connection);
        QCOMPARE(sessions.size(), 3);

        // A decline (m.user) from AAA ends only AAA's request. Element sends m.user by itself when
        // it gets a request while an older one from the same user is still open, so a stale
        // device must not end the requests to the others.
        deliverToDevice(connection,
                        toDeviceEvent("m.key.verification.cancel"_L1, connection->userId(),
                                      { { "transaction_id"_L1, sessions["AAA"_L1]->transactionId() },
                                        { "code"_L1, "m.user"_L1 },
                                        { "reason"_L1, "test"_L1 } }));
        QCOMPARE(newSessionSpy.count(), 0);
        QCOMPARE(sessions["AAA"_L1]->state(), KeyVerificationSession::CANCELED);
        QCOMPARE(sessions["AAA"_L1]->error(), KeyVerificationSession::REMOTE_USER);
        QCOMPARE(sessions["BBB"_L1]->state(), KeyVerificationSession::WAITINGFORREADY);
        QCOMPARE(sessions["CCC"_L1]->state(), KeyVerificationSession::WAITINGFORREADY);

        // CCC accepts
        deliverToDevice(connection,
                        toDeviceEvent("m.key.verification.ready"_L1, connection->userId(),
                                      { { "transaction_id"_L1, sessions["CCC"_L1]->transactionId() },
                                        { "from_device"_L1, "CCC"_L1 },
                                        { "methods"_L1, QJsonArray{ SasV1Method } } }));
        QCOMPARE(newSessionSpy.count(), 1);
        QCOMPARE(newSessionSpy.at(0).at(0).value<KeyVerificationSession*>(), sessions["CCC"_L1]);
        QCOMPARE(sessions["BBB"_L1]->error(), KeyVerificationSession::SESSION_ACCEPTED);
    }

    // A second "Verify this device" while the requests of the first are unanswered: a device that
    // gets a new request while it has an open one from the same user cancels both (Element does),
    // so the open ones must be cancelled first, and each cancel must reach its device before the
    // new request does.
    void testSelfVerificationRetryCancelsOpenRequests()
    {
        auto connection = connectionWithOwnDevices();
        QList<SentToDevice> sent;
        QSet<QString> seenEndpoints;
        QObject guard;
        connect(connection, &Connection::requestFailed, &guard,
                [&sent, &seenEndpoints](BaseJob* job) { sent += sentToDevice(job, seenEndpoints); });
        connection->startSelfVerification();
        QCoreApplication::processEvents();
        QHash<QString, QPointer<KeyVerificationSession>> first;
        QHash<QString, QString> firstIds;
        for (const auto& [device, session] : sessionsByDevice(connection).asKeyValueRange()) {
            first.insert(device, session);
            firstIds.insert(device, session->transactionId());
        }
        QCOMPARE(first.size(), 3);
        // A request to another user is not affected
        auto other = connection->startKeyVerificationSession("@alice:localhost"_L1, "BBB"_L1);
        QCoreApplication::processEvents();
        QCOMPARE(other->state(), KeyVerificationSession::WAITINGFORREADY);

        // AAA declines, BBB and CCC do not answer
        deliverToDevice(connection,
                        toDeviceEvent("m.key.verification.cancel"_L1, connection->userId(),
                                      { { "transaction_id"_L1, first["AAA"_L1]->transactionId() },
                                        { "code"_L1, "m.user"_L1 },
                                        { "reason"_L1, "test"_L1 } }));
        QCOMPARE(first["AAA"_L1]->state(), KeyVerificationSession::CANCELED);

        connection->startSelfVerification();
        for (const auto& device : { "BBB"_L1, "CCC"_L1 }) {
            QVERIFY(first[device]);
            QCOMPARE(first[device]->state(), KeyVerificationSession::CANCELED);
            QCOMPARE(first[device]->error(), KeyVerificationSession::USER);
        }
        QCOMPARE(other->state(), KeyVerificationSession::WAITINGFORREADY);
        QCoreApplication::processEvents(); // The new sessions send their requests
        QHash<QString, QString> second;
        for (auto* session : connection->findChildren<KeyVerificationSession*>())
            if (session != other && session->state() == KeyVerificationSession::WAITINGFORREADY)
                second.insert(session->remoteDeviceId(), session->transactionId());
        QCOMPARE(second.size(), 3);

        // 3 + 3 requests, 2 cancels and the request to @alice
        QTRY_COMPARE_WITH_TIMEOUT(sent.size(), 9, 30s);
        using Messages = QList<std::pair<QString, QString>>; // Event type, transaction id
        const auto toOwnDevice = [&sent, connection](const QString& device) {
            Messages result;
            for (const auto& message : std::as_const(sent))
                if (message.userId == connection->userId() && message.deviceId == device)
                    result.append({ message.type, message.content["transaction_id"_L1].toString() });
            return result;
        };
        const auto request = "m.key.verification.request"_L1;
        const auto cancel = "m.key.verification.cancel"_L1;
        QCOMPARE(toOwnDevice("AAA"_L1),
                 (Messages{ { request, firstIds["AAA"_L1] }, { request, second["AAA"_L1] } }));
        for (const auto& device : { "BBB"_L1, "CCC"_L1 })
            QCOMPARE(toOwnDevice(device), (Messages{ { request, firstIds[device] },
                                                     { cancel, firstIds[device] },
                                                     { request, second[device] } }));
        for (const auto& message : std::as_const(sent))
            if (message.type == cancel)
                QCOMPARE(message.content["code"_L1].toString(), "m.user"_L1);
    }

    // As the receiver of a request we send ready and then start. The start must go out only after
    // the ready request has finished: the server keeps the order in which it gets the requests,
    // and a device that gets the start before the ready drops it (KDE bug 508483).
    void testIncomingStartGoesOutAfterReady()
    {
        auto connection = Connection::makeMockConnection("@carl:localhost"_L1);
        QByteArrayList finishedRequests;
        QObject guard;
        connect(connection, &Connection::requestFailed, &guard, [&finishedRequests](BaseJob* job) {
            finishedRequests += (job->*EndpointPeek::endpoint)();
        });
        const auto transactionId = "ready_then_start"_L1;
        auto session = new KeyVerificationSession(
            u"@bob:localhost"_s,
            KeyVerificationRequestEvent(transactionId, u"DEFABC"_s, { SasV1Method },
                                        QDateTime::currentDateTime()),
            connection, false);
        session->sendReady();
        QCOMPARE(session->state(), KeyVerificationSession::WAITINGFORACCEPT);
        // Only the ready request has been made so far
        QByteArrayList requests;
        for (auto* job : connection->findChildren<BaseJob*>())
            if (const auto endpoint = (job->*EndpointPeek::endpoint)(); endpoint.contains("/sendToDevice/"))
                requests += endpoint;
        QCOMPARE(requests.size(), 1);
        QVERIFY(requests.front().contains("m.key.verification.ready"));
        // The mock connection fails every request; the start follows once the ready one finished
        QTRY_COMPARE(finishedRequests.size(), 2);
        QVERIFY(finishedRequests[0].contains("m.key.verification.ready"));
        QVERIFY(finishedRequests[1].contains("m.key.verification.start"));
    }
};
QTEST_GUILESS_MAIN(TestKeyVerificationSession)
#include "testkeyverification.moc"
