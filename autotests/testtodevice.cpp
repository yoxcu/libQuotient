// SPDX-FileCopyrightText: 2026 Michael Auer <mick@yoxcu.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include <Quotient/connection_p.h>
#include <Quotient/connectiondata.h>
#include <Quotient/connectionencryptiondata_p.h>
#include <Quotient/e2ee/qolminboundsession.h>
#include <Quotient/e2ee/qolmoutboundsession.h>
#include <Quotient/events/keyverificationevent.h>
#include <Quotient/events/roomkeyevent.h>
#include <Quotient/room.h>
#include <Quotient/syncdata.h>
#include <Quotient/e2ee/cryptoutils.h>

#include <olm/pk.h>

#include <QtCore/QJsonArray>
#include <QtCore/QPointer>
#include <QtCore/QScopeGuard>
#include <QtCore/QStandardPaths>
#include <QtNetwork/QTcpServer>
#include <QtNetwork/QTcpSocket>
#include <QtTest/QTest>

using namespace Quotient;

namespace {
//! A minimal homeserver that answers every request with a canned JSON object
class MockServer : public QTcpServer {
public:
    QHash<QString, QJsonObject> replies; // path fragment -> reply
    int status = 200;
    QList<std::pair<QString, QJsonObject>> requests; // path, body
    QString holdNext; // the next request with this in its path gets its reply on release()
    QList<std::function<void()>> held;

    MockServer()
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (auto* socket = nextPendingConnection())
                serve(socket);
        });
    }

    QUrl url() const { return QUrl(u"http://127.0.0.1:%1"_s.arg(serverPort())); }

    void release()
    {
        for (const auto& reply : std::exchange(held, {}))
            reply();
    }

    qsizetype count(QLatin1String pathFragment) const
    {
        return std::ranges::count_if(requests, [pathFragment](const auto& r) {
            return r.first.contains(pathFragment);
        });
    }

private:
    void serve(QTcpSocket* socket)
    {
        auto buffer = std::make_shared<QByteArray>();
        connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
        connect(socket, &QTcpSocket::readyRead, socket, [this, socket, buffer] {
            buffer->append(socket->readAll());
            while (true) {
                const auto headerEnd = buffer->indexOf("\r\n\r\n");
                if (headerEnd < 0)
                    return;
                const auto header = buffer->left(headerEnd);
                qsizetype length = 0;
                for (const auto& line : header.split('\n'))
                    if (line.toLower().startsWith("content-length:"))
                        length = line.mid(15).trimmed().toLongLong();
                if (buffer->size() < headerEnd + 4 + length)
                    return;
                const auto path =
                    QString::fromLatin1(header.left(header.indexOf("\r\n")).split(' ').value(1));
                requests.append(
                    { path, QJsonDocument::fromJson(buffer->mid(headerEnd + 4, length)).object() });
                buffer->remove(0, headerEnd + 4 + length);

                QJsonObject reply;
                for (const auto& [fragment, r] : replies.asKeyValueRange())
                    if (path.contains(fragment))
                        reply = r;
                const auto body = QJsonDocument(reply).toJson(QJsonDocument::Compact);
                const auto response = "HTTP/1.1 " + QByteArray::number(status)
                                      + " X\r\nContent-Type: application/json\r\nContent-Length: "
                                      + QByteArray::number(body.size()) + "\r\n\r\n" + body;
                if (!holdNext.isEmpty() && path.contains(holdNext)) {
                    holdNext.clear();
                    held.append([socket = QPointer(socket), response] {
                        if (socket)
                            socket->write(response);
                    });
                } else
                    socket->write(response);
            }
        });
    }
};
} // namespace

class TestToDevice : public QObject {
    Q_OBJECT

    // Like Connection::makeMockConnection() but with a device id
    Connection* makeConnection(const QString& userId, const QString& deviceId,
                               bool encryption = true)
    {
        auto* c = new Connection(this);
        c->d->data->setIdentity(userId, deviceId, "token");
        if (encryption) {
            c->d->encryptionData =
                std::make_unique<_impl::ConnectionEncryptionData>(c, PicklingKey::generate());
            c->d->encryptionData->database.clear();
            c->d->encryptionData->olmAccount.setupNewAccount();
        }
        return c;
    }

    // Let \p c know the device keys of \p other, as if a key query returned them
    static void learnDeviceKeys(Connection* c, const Connection* other)
    {
        const QJsonObject json{
            { "device_keys"_L1,
              QJsonObject{ { other->userId(),
                             QJsonObject{ { other->deviceId(),
                                            toJson(other->olmAccount()->deviceKeys()) } } } } }
        };
        auto jobMock = Mocked<QueryKeysJob>(QHash<QString, QStringList>{});
        jobMock.setResult(QJsonDocument(json));
        c->d->encryptionData->handleQueryKeys(collectResponse(&jobMock));
    }

    // Let the server hand out one signed one-time key of \p c
    static void serveOneTimeKey(MockServer& server, Connection* c)
    {
        auto* account = c->olmAccount();
        account->generateOneTimeKeys(1);
        QJsonObject oneTimeKeys;
        for (const auto& [keyId, key] :
             account->signOneTimeKeys(account->oneTimeKeys()).asKeyValueRange())
            oneTimeKeys.insert(keyId, std::get<SignedOneTimeKey>(key).toJson());
        server.replies.insert(
            u"/keys/claim"_s,
            QJsonObject{
                { "one_time_keys"_L1,
                  QJsonObject{ { c->userId(), QJsonObject{ { c->deviceId(), oneTimeKeys } } } } } });
    }

    // Decrypt the Olm message for \p to in a captured /sendToDevice body
    static EventPtr decryptFor(Connection* to, const Connection* from, const QJsonObject& sendBody)
    {
        const auto event =
            loadEvent<EncryptedEvent>(QJsonObject{ { "type"_L1, "m.room.encrypted"_L1 },
                                                   { "sender"_L1, from->userId() },
                                                   { "content"_L1, messageFor(sendBody, to) } });
        return to->d->encryptionData->sessionDecryptMessage(*event).first;
    }

    // An encrypted room with \p c and \p others in it
    static Room* makeEncryptedRoom(Connection* c, const QString& roomId, const QStringList& others)
    {
        const auto state = [c](const QString& type, const QString& stateKey, const QJsonObject& content) {
            return QJsonObject{ { "type"_L1, type },
                                { "state_key"_L1, stateKey },
                                { "event_id"_L1, u"$"_s + type + stateKey },
                                { "sender"_L1, c->userId() },
                                { "origin_server_ts"_L1, 1000 },
                                { "content"_L1, content } };
        };
        QJsonArray events{ state(u"m.room.encryption"_s, {},
                                 { { "algorithm"_L1, "m.megolm.v1.aes-sha2"_L1 } }) };
        for (const auto& userId : QStringList{ c->userId() } + others)
            events.append(state(u"m.room.member"_s, userId, { { "membership"_L1, "join"_L1 } }));
        SyncData data;
        data.parseJson(QJsonObject{
            { "next_batch"_L1, "s1"_L1 },
            { "rooms"_L1,
              QJsonObject{ { "join"_L1,
                             QJsonObject{ { roomId,
                                            QJsonObject{ { "state"_L1,
                                                           QJsonObject{ { "events"_L1, events } } } } } } } } } });
        c->onSyncSuccess(std::move(data));
        QCoreApplication::processEvents();
        return c->room(roomId);
    }

    struct Received {
        QString type;
        QJsonObject content;
        QString senderId;
        std::optional<EncryptionInfo> info;
    };

    void watch(Connection* c)
    {
        received.clear();
        connect(c, &Connection::toDeviceEventReceived, this,
                [this](const Event& event, const QString& senderId,
                       const std::optional<EncryptionInfo>& info) {
                    received.append({ event.matrixType(), event.contentJson(), senderId, info });
                });
    }

    static QJsonObject messageFor(const QJsonObject& sendBody, const Connection* c)
    {
        return sendBody["messages"_L1][c->userId()][c->deviceId()].toObject();
    }

    QList<Received> received;

    // Gives \p userId a new master and self-signing key in a /keys/query
    // answer, and signs \p deviceId with it
    static void replaceIdentity(QJsonObject& keys, const QString& userId, const QString& deviceId,
                                char seedByte)
    {
        const auto keyPair = [](char byte) {
            const QByteArray seed(int(olm_pk_signing_seed_length()), byte);
            QByteArray publicKey(int(olm_pk_signing_public_key_length()), 0);
            auto* signing = olm_pk_signing(new uint8_t[olm_pk_signing_size()]);
            olm_pk_signing_key_from_seed(signing, publicKey.data(), size_t(publicKey.size()),
                                         seed.data(), size_t(seed.size()));
            olm_clear_pk_signing(signing);
            delete[] reinterpret_cast<uint8_t*>(signing);
            return std::pair{ seed, QString::fromLatin1(publicKey) };
        };
        const auto signedBy = [&userId](QJsonObject object, const std::pair<QByteArray, QString>& key) {
            object.remove("signatures"_L1);
            const auto signature =
                sign(key.first, QJsonDocument(object).toJson(QJsonDocument::Compact));
            object["signatures"_L1] = QJsonObject{
                { userId, QJsonObject{ { "ed25519:"_L1 + key.second, QString::fromLatin1(signature) } } }
            };
            return object;
        };
        const auto master = keyPair(seedByte);
        const auto selfSigning = keyPair(char(seedByte + 100));
        const auto crossSigningKey = [&userId](const QString& usage, const QString& key) {
            return QJsonObject{ { "user_id"_L1, userId },
                                { "usage"_L1, QJsonArray{ usage } },
                                { "keys"_L1, QJsonObject{ { "ed25519:"_L1 + key, key } } } };
        };
        auto masterKeys = keys["master_keys"_L1].toObject();
        masterKeys[userId] = crossSigningKey(u"master"_s, master.second);
        keys["master_keys"_L1] = masterKeys;
        auto selfSigningKeys = keys["self_signing_keys"_L1].toObject();
        selfSigningKeys[userId] = signedBy(crossSigningKey(u"self_signing"_s, selfSigning.second), master);
        keys["self_signing_keys"_L1] = selfSigningKeys;

        auto deviceKeys = keys["device_keys"_L1].toObject();
        auto devices = deviceKeys[userId].toObject();
        const auto device = devices[deviceId].toObject();
        // As the client checks it: the DeviceKeys fields only
        QJsonObject toSign;
        for (const auto field : { "algorithms"_L1, "device_id"_L1, "keys"_L1, "user_id"_L1 })
            toSign[field] = device[field];
        auto resigned = signedBy(toSign, selfSigning);
        // Keep the device's own signature
        auto signatures = resigned["signatures"_L1].toObject();
        auto userSignatures = signatures[userId].toObject();
        const auto ownKey = "ed25519:"_L1 + deviceId;
        userSignatures[ownKey] = device["signatures"_L1][userId][ownKey];
        signatures[userId] = userSignatures;
        resigned["signatures"_L1] = signatures;
        devices[deviceId] = resigned;
        deviceKeys[userId] = devices;
        keys["device_keys"_L1] = deviceKeys;
    }

private Q_SLOTS:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true);
        QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).removeRecursively();
    }

    void receivePlaintext()
    {
        auto* c = makeConnection(u"@plain:example.org"_s, u"PLAINDEVICE"_s);
        watch(c);
        const QJsonObject content{ { "a"_L1, 1 } };
        c->d->encryptionData->consumeToDeviceEvent(
            loadEvent<Event>(QJsonObject{ { "type"_L1, "org.example.test"_L1 },
                                          { "sender"_L1, "@carol:example.org"_L1 },
                                          { "content"_L1, content } }));
        QCOMPARE(received.size(), 1);
        QCOMPARE(received[0].type, u"org.example.test"_s);
        QCOMPARE(received[0].content, content);
        QCOMPARE(received[0].senderId, u"@carol:example.org"_s);
        QVERIFY(!received[0].info);
    }

    void receiveWithoutEncryption()
    {
        auto* c = makeConnection(u"@noe2ee:example.org"_s, u"NOE2EEDEVICE"_s, false);
        watch(c);
        SyncData sync;
        sync.parseJson(QJsonObject{
            { "next_batch"_L1, "s1"_L1 },
            { "to_device"_L1,
              QJsonObject{ { "events"_L1,
                             QJsonArray{ QJsonObject{ { "type"_L1, "org.example.test"_L1 },
                                                      { "sender"_L1, "@carol:example.org"_L1 },
                                                      { "content"_L1, QJsonObject{} } },
                                         QJsonObject{ { "type"_L1, "m.room.encrypted"_L1 },
                                                      { "sender"_L1, "@carol:example.org"_L1 },
                                                      { "content"_L1, QJsonObject{} } } } } } } });
        c->onSyncSuccess(std::move(sync));
        QCOMPARE(received.size(), 1);
        QCOMPARE(received[0].type, u"org.example.test"_s);
        QVERIFY(!received[0].info);
    }

    void sendWithoutEncryption()
    {
        auto* c = makeConnection(u"@noe2ee2:example.org"_s, u"NOE2EEDEVICE"_s, false);
        const Connection::UsersToDevices devices{ { u"@bob:example.org"_s, { u"BOBDEVICE"_s } } };
        auto future = c->sendEncryptedToDevices(u"org.example.test"_s, {}, devices);
        QVERIFY(future.isFinished());
        QVERIFY(future.result().has_value());
        QCOMPARE(*future.result(), devices);
    }

    void sendAndReceiveEncrypted()
    {
        MockServer server;
        QVERIFY(server.isListening());
        auto* alice = makeConnection(u"@alice:example.org"_s, u"ALICEDEVICE"_s);
        auto* bob = makeConnection(u"@bob:example.org"_s, u"BOBDEVICE"_s);
        alice->d->data->setBaseUrl(server.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(bob, alice);

        serveOneTimeKey(server, bob);
        server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});

        const auto eventType = u"io.element.call.encryption_keys"_s;
        const QJsonObject content{ { "room_id"_L1, "!room:example.org"_L1 },
                                   { "media_key"_L1,
                                     QJsonObject{ { "index"_L1, 0 }, { "key"_L1, "a2V5"_L1 } } } };
        const Connection::UsersToDevices devices{
            { bob->userId(), { bob->deviceId(), u"UNKNOWN"_s } },
            { alice->userId(), { alice->deviceId() } }
        };
        const Connection::UsersToDevices unreachable{ { bob->userId(), { u"UNKNOWN"_s } },
                                                      { alice->userId(), { alice->deviceId() } } };

        // The unknown device is looked up first, then bob's device gets a session
        auto future = alice->sendEncryptedToDevices(eventType, content, devices);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(future.result().has_value());
        QCOMPARE(*future.result(), unreachable);
        QCOMPARE(server.requests.size(), 3);
        QVERIFY(server.requests[0].first.contains("/keys/query"_L1));
        QVERIFY(server.requests[0].second["device_keys"_L1].toObject().contains(bob->userId()));
        server.requests.removeFirst();
        QVERIFY(server.requests[0].first.contains("/keys/claim"_L1));
        QCOMPARE(server.requests[0].second["one_time_keys"_L1].toObject().keys(),
                 QStringList{ bob->userId() });
        QVERIFY(server.requests[1].first.contains("/sendToDevice/m.room.encrypted/"_L1));
        const auto messages = server.requests[1].second["messages"_L1].toObject();
        QCOMPARE(messages.keys(), QStringList{ bob->userId() });
        QCOMPARE(messages[bob->userId()].toObject().keys(), QStringList{ bob->deviceId() });
        QVERIFY(alice->hasOlmSession(bob->userId(), bob->deviceId()));

        watch(bob);
        const auto deliver = [bob, alice](const QJsonObject& message) {
            bob->d->encryptionData->consumeToDeviceEvent(
                loadEvent<Event>(QJsonObject{ { "type"_L1, "m.room.encrypted"_L1 },
                                              { "sender"_L1, alice->userId() },
                                              { "content"_L1, message } }));
        };
        deliver(messageFor(server.requests[1].second, bob));
        QCOMPARE(received.size(), 1);
        QCOMPARE(received[0].type, eventType);
        QCOMPARE(received[0].content, content);
        QCOMPARE(received[0].senderId, alice->userId());
        QVERIFY(received[0].info);
        QCOMPARE(received[0].info->senderDeviceId, alice->deviceId());
        QCOMPARE(received[0].info->senderTrust, SenderTrust::UnsignedDevice);
        QCOMPARE(bob->deviceTrust(alice->userId(), alice->deviceId()), SenderTrust::UnsignedDevice);

        // The session exists now: no second claim
        const Connection::UsersToDevices bobOnly{ { bob->userId(), { bob->deviceId() } } };
        future = alice->sendEncryptedToDevices(eventType, content, bobOnly);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(future.result().has_value());
        QVERIFY(future.result()->isEmpty());
        QCOMPARE(server.requests.size(), 3);
        QVERIFY(server.requests[2].first.contains("/sendToDevice/m.room.encrypted/"_L1));
        bob->database()->setSessionVerified("ed25519:"_L1 + alice->deviceId());
        deliver(messageFor(server.requests[2].second, bob));
        QCOMPARE(received.size(), 2);
        QCOMPARE(received[1].content, content);
        QCOMPARE(received[1].info->senderTrust, SenderTrust::Verified);
        QCOMPARE(bob->deviceTrust(alice->userId(), alice->deviceId()), SenderTrust::Verified);

        // Events that the library handles itself are not passed on
        future = alice->sendEncryptedToDevices(u"m.dummy"_s, {}, bobOnly);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QCOMPARE(server.requests.size(), 4);
        deliver(messageFor(server.requests[3].second, bob));
        QCOMPARE(received.size(), 2);
        // 0.9 does not handle forwarded keys; their secrets must not reach clients
        future = alice->sendEncryptedToDevices(u"m.forwarded_room_key"_s,
                                               { { "session_key"_L1, "c2VjcmV0"_L1 } }, bobOnly);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QCOMPARE(server.requests.size(), 5);
        deliver(messageFor(server.requests[4].second, bob));
        QCOMPARE(received.size(), 2);

        // Known devices need no key query, also right after one has finished
        std::optional<decltype(future)> nested;
        connect(
            alice, &Connection::finishedQueryingKeys, this,
            [&] { nested = alice->sendEncryptedToDevices(eventType, content, bobOnly); },
            Qt::SingleShotConnection);
        alice->d->encryptionData->outdatedUsers += bob->userId();
        alice->d->encryptionData->loadOutdatedUserDevices();
        QVERIFY(QTest::qWaitFor([&nested] { return nested && nested->isFinished(); }));
        QVERIFY(nested->result().has_value());
        QVERIFY(nested->result()->isEmpty());

        // A failed send request gives its status
        server.status = 400;
        server.replies.insert(u"/sendToDevice/"_s, QJsonObject{ { "errcode"_L1, "M_UNKNOWN"_L1 } });
        future = alice->sendEncryptedToDevices(eventType, content, bobOnly);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(!future.result().has_value());
        QCOMPARE(future.result().error().code, BaseJob::IncorrectRequest);
    }

    void outOfOrderDelivery()
    {
        MockServer server;
        auto* alice = makeConnection(u"@alice4:example.org"_s, u"ALICE4DEVICE"_s);
        auto* bob = makeConnection(u"@bob4:example.org"_s, u"BOB4DEVICE"_s);
        alice->d->data->setBaseUrl(server.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(bob, alice);
        serveOneTimeKey(server, bob);
        server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        const Connection::UsersToDevices bobOnly{ { bob->userId(), { bob->deviceId() } } };
        auto future = alice->sendEncryptedToDevices(u"org.example.first"_s, {}, bobOnly);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(future.result().has_value() && future.result()->isEmpty());

        // A verification message waits in the per-device queue of sendToDevice()...
        server.holdNext = u"/sendToDevice/"_s;
        alice->sendToDevice(bob->userId(), bob->deviceId(),
                            KeyVerificationRequestEvent(u"txn"_s, alice->deviceId(),
                                                        { u"m.sas.v1"_s },
                                                        QDateTime::currentDateTime()),
                            true);
        QVERIFY(QTest::qWaitFor([&server] { return server.held.size() == 1; }));
        // ...but a call key to the same device does not wait for it
        const QJsonObject content{ { "key"_L1, "a2V5"_L1 } };
        future =
            alice->sendEncryptedToDevices(u"io.element.call.encryption_keys"_s, content, bobOnly);
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(future.result().has_value() && future.result()->isEmpty());
        server.release();
        QVERIFY(QTest::qWaitFor([alice] { return alice->d->toDeviceQueues.isEmpty(); }));
        QCOMPARE(server.requests.size(), 4); // claim, first, verification, call key
        const auto verificationBody = server.requests[2].second;
        const auto callKeyBody = server.requests[3].second;

        // Bob gets them in the reverse order of encryption; Olm decrypts both
        const auto callKey = decryptFor(bob, alice, callKeyBody);
        QVERIFY(callKey);
        QCOMPARE(callKey->matrixType(), u"io.element.call.encryption_keys"_s);
        QCOMPARE(callKey->contentJson(), content);
        // MSC4147: the sender's signed device keys
        const auto senderDeviceKeys = callKey->fullJson()["sender_device_keys"_L1].toObject();
        QCOMPARE(senderDeviceKeys["device_id"_L1].toString(), alice->deviceId());
        const auto aliceEdKey = alice->d->encryptionData->olmAccount.identityKeys().ed25519;
        QCOMPARE(senderDeviceKeys["keys"_L1]["ed25519:"_L1 + alice->deviceId()].toString(),
                 aliceEdKey);
        QVERIFY(ed25519VerifySignature(aliceEdKey, senderDeviceKeys,
            senderDeviceKeys["signatures"_L1][alice->userId()]["ed25519:"_L1 + alice->deviceId()]
                .toString()));
        const auto verification = decryptFor(bob, alice, verificationBody);
        QVERIFY(verification);
        QCOMPARE(verification->matrixType(), KeyVerificationRequestEvent::TypeId);
    }

    void roomEventEncryptionInfo()
    {
        MockServer server;
        QVERIFY(server.isListening());
        auto* alice = makeConnection(u"@alice3:example.org"_s, u"ALICE3DEVICE"_s);
        auto* bob = makeConnection(u"@bob3:example.org"_s, u"BOB3DEVICE"_s);
        alice->d->data->setBaseUrl(server.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(bob, alice);
        serveOneTimeKey(server, bob);
        server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});

        // Alice shares a megolm session with Bob over Olm
        const auto roomId = u"!room:example.org"_s;
        auto* bobRoom = bob->provideRoom(roomId, JoinState::Join);
        QVERIFY(bobRoom != nullptr);
        QOlmOutboundGroupSession outbound;
        const auto sessionId = QString::fromLatin1(outbound.sessionId());
        const RoomKeyEvent roomKey(MegolmV1AesSha2AlgoKey, roomId, sessionId,
                                   QString::fromLatin1(outbound.sessionKey()));
        auto future = alice->sendEncryptedToDevices(RoomKeyEvent::TypeId, roomKey.contentJson(),
                                                    { { bob->userId(), { bob->deviceId() } } });
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(future.result().has_value() && future.result()->isEmpty());
        bob->d->encryptionData->consumeToDeviceEvent(loadEvent<Event>(
            QJsonObject{ { "type"_L1, "m.room.encrypted"_L1 },
                         { "sender"_L1, alice->userId() },
                         { "content"_L1, messageFor(server.requests.last().second, bob) } }));

        const auto encryptedJson = [&](QOlmOutboundGroupSession& session, const QString& eventId) {
            const QJsonObject payload{ { "type"_L1, "m.room.message"_L1 },
                                       { "room_id"_L1, roomId },
                                       { "content"_L1, QJsonObject{ { "msgtype"_L1, "m.text"_L1 },
                                                                    { "body"_L1, "Hi"_L1 } } } };
            return QJsonObject{
                { "type"_L1, "m.room.encrypted"_L1 },
                { "event_id"_L1, eventId },
                { "sender"_L1, alice->userId() },
                { "origin_server_ts"_L1, 1 },
                { "room_id"_L1, roomId },
                { "content"_L1,
                  QJsonObject{ { "algorithm"_L1, MegolmV1AesSha2AlgoKey },
                               { "ciphertext"_L1,
                                 QString::fromLatin1(session.encrypt(
                                     QJsonDocument(payload).toJson(QJsonDocument::Compact))) },
                               { "session_id"_L1, QString::fromLatin1(session.sessionId()) },
                               { "sender_key"_L1, alice->olmAccount()->identityKeys().curve25519 },
                               { "device_id"_L1, alice->deviceId() } } }
            };
        };
        auto encrypted = loadEvent<EncryptedEvent>(encryptedJson(outbound, u"$e1"_s));
        auto decrypted = bobRoom->decryptMessage(*encrypted);
        QVERIFY(decrypted != nullptr);
        decrypted->setOriginalEvent(std::move(encrypted));
        for (const auto* e : { static_cast<const RoomEvent*>(decrypted.get()),
                               static_cast<const RoomEvent*>(decrypted->originalEvent()) }) {
            const auto info = bob->encryptionInfo(*e, bobRoom);
            QVERIFY(info.has_value());
            QCOMPARE(info->senderDeviceId, alice->deviceId());
            QCOMPARE(info->senderTrust, SenderTrust::UnsignedDevice);
        }
        bob->database()->setSessionVerified("ed25519:"_L1 + alice->deviceId());
        QCOMPARE(bob->encryptionInfo(*decrypted, bobRoom)->senderTrust, SenderTrust::Verified);

        // Cross-signed by its owner, whose identity is not verified
        auto* db = bob->database();
        auto selfSigned = db->prepareQuery(
            "UPDATE tracked_devices SET verified=false, selfVerified=true WHERE matrixId=:userId;"_L1);
        selfSigned.bindValue(":userId"_L1, alice->userId());
        db->execute(selfSigned);
        QCOMPARE(bob->encryptionInfo(*decrypted, bobRoom)->senderTrust,
                 SenderTrust::UnverifiedIdentity);

        // The other sources of a session, as 0.9 stores them
        const auto setSource = [db, &sessionId](const QString& olmSessionId,
                                                const QString& senderKey) {
            auto query = db->prepareQuery(
                "UPDATE inbound_megolm_sessions SET olmSessionId=:olmSessionId, senderKey=:senderKey WHERE sessionId=:sessionId;"_L1);
            query.bindValue(":olmSessionId"_L1, olmSessionId);
            query.bindValue(":senderKey"_L1, senderKey);
            query.bindValue(":sessionId"_L1, sessionId.toLatin1());
            db->execute(query);
        };
        const auto infoFor = [bob, bobRoom](const RoomEvent& e) {
            const auto info = bob->encryptionInfo(e, bobRoom);
            return info ? std::pair{ info->senderDeviceId, info->senderTrust }
                        : std::pair{ u"(none)"_s, SenderTrust::UnknownDevice };
        };
        const auto aliceKey = alice->olmAccount()->identityKeys().curve25519;
        const auto otherKey = bob->olmAccount()->identityKeys().curve25519;
        setSource(u"BACKUP"_s, aliceKey);
        QCOMPARE(infoFor(*decrypted), std::pair(alice->deviceId(), SenderTrust::InsecureSource));
        setSource(u"BACKUP_VERIFIED"_s, aliceKey);
        QCOMPARE(infoFor(*decrypted), std::pair(alice->deviceId(), SenderTrust::Verified));
        // A backup key that is not one of the sender's devices is never Verified
        setSource(u"BACKUP_VERIFIED"_s, otherKey);
        QCOMPARE(infoFor(*decrypted), std::pair(QString(), SenderTrust::UnknownDevice));
        setSource(u"SELF"_s, aliceKey);
        QCOMPARE(infoFor(*decrypted), std::pair(QString(), SenderTrust::MismatchedSender));
        auto ownJson = encryptedJson(outbound, u"$e4"_s);
        ownJson.insert("sender"_L1, bob->userId());
        QCOMPARE(infoFor(*loadEvent<EncryptedEvent>(ownJson)),
                 std::pair(bob->deviceId(), SenderTrust::Verified));
        setSource(u"OLMSESSION"_s, otherKey); // Not a device of the sender
        QCOMPARE(infoFor(*decrypted), std::pair(QString(), SenderTrust::UnknownDevice));

        // No room, a session of another room, an unknown session, an unencrypted event
        QVERIFY(!bob->encryptionInfo(*decrypted, nullptr));
        QVERIFY(!bob->encryptionInfo(*decrypted,
                                     bob->provideRoom(u"!other:example.org"_s, JoinState::Join)));
        QOlmOutboundGroupSession unknown;
        QVERIFY(!bob->encryptionInfo(*loadEvent<EncryptedEvent>(encryptedJson(unknown, u"$e2"_s)),
                                     bobRoom));
        const auto plain = loadEvent<RoomEvent>(
            QJsonObject{ { "type"_L1, "m.room.message"_L1 },
                         { "event_id"_L1, "$e3"_L1 },
                         { "sender"_L1, alice->userId() },
                         { "content"_L1, QJsonObject{ { "body"_L1, "Hi"_L1 } } } });
        QVERIFY(!bob->encryptionInfo(*plain, bobRoom));
    }

    void deviceTrust()
    {
        auto path = QString::fromUtf8(__FILE__);
        QFile file(path.left(path.lastIndexOf(QDir::separator())) + "/cross_signing_data.json"_L1);
        QVERIFY(file.open(QIODevice::ReadOnly));
        auto keys = QJsonDocument::fromJson(file.readAll()).object();
        const auto load = [](Connection* c, const QJsonObject& json) {
            auto jobMock = Mocked<QueryKeysJob>(QHash<QString, QStringList>{});
            jobMock.setResult(QJsonDocument(json));
            c->d->encryptionData->handleQueryKeys(collectResponse(&jobMock));
        };
        const auto own = u"@tobiasfella:kde.org"_s;
        const auto aloy = u"@aloy:kde.org"_s;
        const auto carl = u"@carl:kde.org"_s;
        auto* c = makeConnection(own, u"OWNDEVICE"_s);
        load(c, keys);

        QCOMPARE(c->deviceTrust(own, u"OWNDEVICE"_s), SenderTrust::Verified);
        QCOMPARE(c->deviceTrust(carl, u"DCVUBIMZJJ"_s), SenderTrust::UnverifiedIdentity);
        QCOMPARE(c->deviceTrust(aloy, u"BUJGIJTVJB"_s), SenderTrust::UnverifiedIdentity);
        QCOMPARE(c->deviceTrust(aloy, u"VJIBVDKIST"_s), SenderTrust::UnsignedDevice);
        QCOMPARE(c->deviceTrust(aloy, u"NOSUCHDEVICE"_s), SenderTrust::UnknownDevice);
        QCOMPARE(c->deviceTrust(aloy, {}), SenderTrust::UnknownDevice);
        QCOMPARE(c->deviceTrust(u"@nobody:kde.org"_s, u"NOSUCHDEVICE"_s),
                 SenderTrust::UnknownDevice);

        // Our identity is verified and has signed aloy's, not carl's
        c->database()->setMasterKeyVerified("iiNvK2+mJtBXj6t+FVnaPBZ4e/M/n84wPJBfUVN38OE"_L1);
        load(c, keys);
        QCOMPARE(c->deviceTrust(own, u"LTLVYDIVMO"_s), SenderTrust::Verified);
        QCOMPARE(c->deviceTrust(aloy, u"BUJGIJTVJB"_s), SenderTrust::Verified);
        QCOMPARE(c->deviceTrust(aloy, u"VJIBVDKIST"_s), SenderTrust::UnsignedDevice);
        QCOMPARE(c->deviceTrust(carl, u"DCVUBIMZJJ"_s), SenderTrust::UnverifiedIdentity);

        // carl's identity, never verified, is replaced by a valid new one
        auto changed = keys;
        replaceIdentity(changed, carl, u"DCVUBIMZJJ"_s, 1);
        load(c, changed);
        QCOMPARE(c->deviceTrust(carl, u"DCVUBIMZJJ"_s), SenderTrust::UnverifiedIdentity);

        // aloy's verified identity is replaced by a valid new one that signs the device
        replaceIdentity(changed, aloy, u"BUJGIJTVJB"_s, 2);
        load(c, changed);
        QCOMPARE(c->deviceTrust(aloy, u"BUJGIJTVJB"_s), SenderTrust::VerificationViolation);
        QCOMPARE(c->deviceTrust(aloy, u"VJIBVDKIST"_s), SenderTrust::UnsignedDevice);
        // Still after the next query
        load(c, changed);
        QCOMPARE(c->deviceTrust(aloy, u"BUJGIJTVJB"_s), SenderTrust::VerificationViolation);
        // Until the new identity is verified
        c->database()->setMasterKeyVerified(
            changed["master_keys"_L1][aloy]["keys"_L1].toObject().begin()->toString());
        QCOMPARE(c->deviceTrust(aloy, u"BUJGIJTVJB"_s), SenderTrust::Verified);

        // A key that signs nothing leaves the devices unsigned
        auto masterKeys = keys["master_keys"_L1].toObject();
        auto aloyKey = masterKeys[aloy].toObject();
        aloyKey["keys"_L1] = QJsonObject{ { "ed25519:bmV3"_L1, "bmV3"_L1 } };
        masterKeys[aloy] = aloyKey;
        keys["master_keys"_L1] = masterKeys;
        load(c, keys);
        QCOMPARE(c->deviceTrust(aloy, u"BUJGIJTVJB"_s), SenderTrust::UnsignedDevice);

        auto* noE2ee = makeConnection(u"@noe2ee3:example.org"_s, u"NOE2EEDEVICE"_s, false);
        QCOMPARE(noE2ee->deviceTrust(noE2ee->userId(), noE2ee->deviceId()),
                 SenderTrust::UnknownDevice);
    }

    void keyShareDuringKeyQuery()
    {
        MockServer server;
        auto* alice = makeConnection(u"@alice5:example.org"_s, u"ALICE5DEVICE"_s);
        auto* bob = makeConnection(u"@bob5:example.org"_s, u"BOB5DEVICE"_s);
        alice->d->data->setBaseUrl(server.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(bob, alice);
        serveOneTimeKey(server, bob);
        server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        auto& e2ee = *alice->d->encryptionData;

        // A device list change starts a key query that is not answered yet
        server.holdNext = u"/keys/query"_s;
        e2ee.trackedUsers += bob->userId();
        e2ee.outdatedUsers += bob->userId();
        e2ee.loadOutdatedUserDevices();
        QVERIFY(QTest::qWaitFor([&server] { return server.held.size() == 1; }));
        // A room key share waits for that query; then a call key goes to an unknown device
        QOlmOutboundGroupSession outbound;
        e2ee.sendSessionKeyToDevices(u"!room5:example.org"_s, outbound,
                                     { { bob->userId(), bob->deviceId() } });
        const Connection::UsersToDevices unknown{ { bob->userId(), { u"UNKNOWN"_s } } };
        auto future =
            alice->sendEncryptedToDevices(u"io.element.call.encryption_keys"_s, {}, unknown);
        QCOMPARE(server.count("/keys/query"_L1), 1); // The second query waits for the first one
        server.release();
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        QVERIFY(future.result().has_value());
        QCOMPARE(*future.result(), unknown);
        QList<QJsonObject> queries;
        for (const auto& [path, body] : server.requests)
            if (path.contains("/keys/query"_L1))
                queries.append(body);
        QCOMPARE(queries.size(), 2);
        QVERIFY(queries[1]["device_keys"_L1].toObject().contains(bob->userId()));

        // The room key share was not lost
        QVERIFY(QTest::qWaitFor([&server] { return server.count("/sendToDevice/"_L1) == 1; }));
        const auto it = std::ranges::find_if(server.requests, [](const auto& r) {
            return r.first.contains("/sendToDevice/m.room.encrypted/"_L1);
        });
        const auto roomKey = decryptFor(bob, alice, it->second);
        QVERIFY(roomKey);
        QCOMPARE(roomKey->matrixType(), RoomKeyEvent::TypeId);
    }

    void encryptedEventAfterRoomKey()
    {
        MockServer server;
        auto* alice = makeConnection(u"@alice6:example.org"_s, u"ALICE6DEVICE"_s);
        auto* bob = makeConnection(u"@bob6:example.org"_s, u"BOB6DEVICE"_s);
        alice->d->data->setBaseUrl(server.url());
        alice->d->useEncryption = true;
        learnDeviceKeys(alice, bob);
        serveOneTimeKey(server, bob);
        server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        server.replies.insert(u"/keys/upload"_s, QJsonObject{ { "one_time_key_counts"_L1, QJsonObject{} } });
        server.replies.insert(u"/send/"_s, QJsonObject{ { "event_id"_L1, "$sent"_L1 } });

        auto* room = makeEncryptedRoom(alice, u"!room6:example.org"_s, { bob->userId() });
        QVERIFY(room && room->usesEncryption());

        // The event waits until bob has the room key: else bob gets it first
        server.holdNext = u"/sendToDevice/"_s;
        room->postText(u"first"_s);
        QVERIFY(QTest::qWaitFor([&server] { return server.held.size() == 1; }));
        room->postText(u"second"_s);
        QTest::qWait(200);
        QCOMPARE(server.count("/send/m.room.encrypted"_L1), 0);
        server.release();
        QVERIFY(QTest::qWaitFor([&server] { return server.count("/send/m.room.encrypted"_L1) == 2; }));
        QStringList sent;
        for (const auto& [path, body] : server.requests)
            if (path.contains("/send/m.room.encrypted/"_L1))
                sent += path.section(u'/', -1);
        QCOMPARE(sent.size(), 2);
        // In the order they were posted
        QCOMPARE(sent[0], room->pendingEvents()[0]->transactionId());
        QCOMPARE(sent[1], room->pendingEvents()[1]->transactionId());
    }

    void olmSessionChoice()
    {
        MockServer aliceServer;
        MockServer bobServer;
        auto* alice = makeConnection(u"@alice5:example.org"_s, u"ALICE5DEVICE"_s);
        auto* bob = makeConnection(u"@bob5:example.org"_s, u"BOB5DEVICE"_s);
        alice->d->data->setBaseUrl(aliceServer.url());
        bob->d->data->setBaseUrl(bobServer.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(bob, alice);
        aliceServer.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        bobServer.replies.insert(u"/sendToDevice/"_s, QJsonObject{});

        const auto curveKey = [](const Connection* c) {
            return c->olmAccount()->identityKeys().curve25519.toLatin1();
        };
        // The session ids of \p c with \p other, in memory and as loaded from the database
        const auto sessionIds = [&curveKey](Connection* c, const Connection* other) {
            QByteArrayList ids;
            for (const auto& session : c->d->encryptionData->olmSessions[curveKey(other)])
                ids.append(session.sessionId());
            return ids;
        };
        const auto storedIds = [&curveKey](Connection* c, const Connection* other) {
            QByteArrayList ids;
            for (const auto& session : c->database()->loadOlmSessions()[curveKey(other)])
                ids.append(session.sessionId());
            return ids;
        };
        const auto send = [](Connection* from, const Connection* to, MockServer& server,
                             const QString& type) {
            const auto future = from->sendEncryptedToDevices(
                type, {}, { { to->userId(), { to->deviceId() } } });
            QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
            QVERIFY(future.result().has_value() && future.result()->isEmpty());
            QVERIFY(server.requests.last().first.contains("/sendToDevice/m.room.encrypted/"_L1));
        };
        const auto lastType = [&curveKey](MockServer& server, const Connection* to) {
            return messageFor(server.requests.last().second, to)["ciphertext"_L1]
                       [QString::fromLatin1(curveKey(to))]["type"_L1]
                .toInt(-1);
        };

        // Session 1, used both ways
        serveOneTimeKey(aliceServer, bob);
        send(alice, bob, aliceServer, u"org.example.one"_s);
        QVERIFY(decryptFor(bob, alice, aliceServer.requests.last().second));
        QTest::qWait(5); // distinct timestamps
        send(bob, alice, bobServer, u"org.example.two"_s);
        QCOMPARE(lastType(bobServer, alice), int(QOlmMessage::General));
        QVERIFY(decryptFor(alice, bob, bobServer.requests.last().second));
        const auto first = sessionIds(alice, bob);
        QCOMPARE(first.size(), 1);
        QCOMPARE(sessionIds(bob, alice), first);

        // Session 2: alice sends on the newest session, as a pre-key message
        QTest::qWait(5);
        serveOneTimeKey(aliceServer, bob);
        auto* bobAccount = bob->olmAccount();
        QVERIFY(alice->d->encryptionData->createOlmSession(
            bob->userId(), bob->deviceId(),
            bobAccount->signOneTimeKeys(bobAccount->oneTimeKeys())));
        const auto second = sessionIds(alice, bob);
        QCOMPARE(second.size(), 2);
        QCOMPARE(second[1], first[0]);
        QCOMPARE(storedIds(alice, bob), second);
        send(alice, bob, aliceServer, u"org.example.three"_s);
        QCOMPARE(lastType(aliceServer, bob), int(QOlmMessage::PreKey));
        QVERIFY(decryptFor(bob, alice, aliceServer.requests.last().second));
        // The receiver puts it first too, in memory and in the database
        QCOMPARE(sessionIds(bob, alice), second);
        QCOMPARE(storedIds(bob, alice), second);

        // A message on the older session still decrypts and makes it the newest
        QTest::qWait(5);
        std::ranges::reverse(alice->d->encryptionData->olmSessions[curveKey(bob)]);
        send(alice, bob, aliceServer, u"org.example.four"_s);
        QCOMPARE(lastType(aliceServer, bob), int(QOlmMessage::General));
        const auto onOlder = aliceServer.requests.last().second;
        const auto decrypted = decryptFor(bob, alice, onOlder);
        QVERIFY(decrypted);
        QCOMPARE(decrypted->matrixType(), u"org.example.four"_s);
        QCOMPARE(sessionIds(bob, alice), (QByteArrayList{ first[0], second[0] }));
        QCOMPARE(storedIds(bob, alice), sessionIds(bob, alice));
        QCOMPARE(bobServer.count("/keys/claim"_L1), 0);

        // The ratchet is stored after decryption: a second delivery of the same
        // message fails also after a restart
        bob->d->encryptionData->olmSessions = bob->database()->loadOlmSessions();
        auto& bobEncryption = *bob->d->encryptionData;
        const auto recoveryClaim = std::pair{ alice->userId(), alice->deviceId() };
        const auto beforeRecovery = sessionIds(bob, alice);
        const auto sent = bobServer.count("/sendToDevice/"_L1);
        const auto defaultBackoff = BaseJob::defaultBackoffStrategy();
        auto noRetries = defaultBackoff;
        noRetries.maxRetries = 0;
        BaseJob::setDefaultBackoffStrategy(noRetries);
        const auto restoreBackoff = qScopeGuard(
            [&defaultBackoff] { BaseJob::setDefaultBackoffStrategy(defaultBackoff); });
        const auto pendingClaimJobs = [](const Connection* c) {
            QList<ClaimKeysJob*> jobs;
            for (auto* job : c->findChildren<BaseJob*>())
                if (job->status().code == BaseJob::Pending)
                    if (auto* claim = dynamic_cast<ClaimKeysJob*>(job))
                        jobs.append(claim);
            return jobs;
        };
        const auto waitForClaim = [](Connection* c, MockServer& server, qsizetype expected) {
            return QTest::qWaitFor([c, &server, expected] {
                return server.count("/keys/claim"_L1) == expected
                       && c->d->encryptionData->recoveryClaimsInFlight.isEmpty();
            });
        };

        // A replay while the first claim is held does not synchronously create
        // another job
        serveOneTimeKey(bobServer, alice);
        bobServer.holdNext = u"/keys/claim"_s;
        const auto jobsBeforeCancel = pendingClaimJobs(bob).size();
        QVERIFY(!decryptFor(bob, alice, onOlder));
        QCOMPARE(pendingClaimJobs(bob).size(), jobsBeforeCancel + 1);
        QVERIFY(QTest::qWaitFor([&bobServer] { return bobServer.held.size() == 1; }));
        QCOMPARE(bobServer.count("/keys/claim"_L1), 1);
        QVERIFY(bobEncryption.recoveryClaimsInFlight.contains(recoveryClaim));
        const auto jobsDuringHold = pendingClaimJobs(bob).size();
        QVERIFY(!decryptFor(bob, alice, onOlder));
        QCOMPARE(pendingClaimJobs(bob).size(), jobsDuringHold);
        QCOMPARE(bobServer.count("/keys/claim"_L1), 1);
        QCOMPARE(bobServer.count("/sendToDevice/"_L1), sent);

        // Cancelling the held claim cleans up the in-flight marker and allows
        // the next replay to recover. Drain the job before releasing the reply
        // and checking for late side effects.
        const auto pendingJobs = pendingClaimJobs(bob);
        QCOMPARE(pendingJobs.size(), 1);
        QPointer<ClaimKeysJob> canceledClaim = pendingJobs.first();
        canceledClaim->abandon();
        QTRY_VERIFY(canceledClaim.isNull());
        QTRY_VERIFY(bobEncryption.recoveryClaimsInFlight.isEmpty());
        bobServer.release();
        QCoreApplication::processEvents();
        QCOMPARE(bobServer.count("/keys/claim"_L1), 1);
        QCOMPARE(bobServer.count("/sendToDevice/"_L1), sent);
        QCOMPARE(sessionIds(bob, alice), beforeRecovery);
        QVERIFY(!bobEncryption.triedDevices.contains(recoveryClaim));
        QCOMPARE(bobEncryption.recoveryClaimAttempts.value(recoveryClaim), 1);

        // An HTTP error with a valid key body neither creates a session nor
        // marks the device as tried, so the next replay retries the claim
        bobServer.status = 500;
        const auto jobsBeforeHttpError = pendingClaimJobs(bob).size();
        QVERIFY(!decryptFor(bob, alice, onOlder));
        QCOMPARE(pendingClaimJobs(bob).size(), jobsBeforeHttpError + 1);
        QVERIFY(waitForClaim(bob, bobServer, 2));
        QCOMPARE(bobServer.count("/sendToDevice/"_L1), sent);
        QCOMPARE(sessionIds(bob, alice), beforeRecovery);
        QVERIFY(!bobEncryption.triedDevices.contains(recoveryClaim));
        QCOMPARE(bobEncryption.recoveryClaimAttempts.value(recoveryClaim), 2);

        // The third and final attempt succeeds and bob starts a new session...
        bobServer.status = 200;
        const auto jobsBeforeSuccess = pendingClaimJobs(bob).size();
        QVERIFY(!decryptFor(bob, alice, onOlder));
        QCOMPARE(pendingClaimJobs(bob).size(), jobsBeforeSuccess + 1);
        QVERIFY(QTest::qWaitFor([&bobServer, sent] {
            return bobServer.count("/sendToDevice/"_L1) > sent;
        }));
        QVERIFY(bobServer.requests.last().first.contains("/sendToDevice/m.room.encrypted/"_L1));
        QVERIFY(waitForClaim(bob, bobServer, 3));
        QCOMPARE(bobServer.count("/keys/claim"_L1), 3);
        QVERIFY(bobEncryption.recoveryClaimsInFlight.isEmpty());
        QVERIFY(bobEncryption.triedDevices.contains(recoveryClaim));
        QCOMPARE(bobEncryption.recoveryClaimAttempts.value(recoveryClaim), 3);
        const auto recovered = sessionIds(bob, alice);
        QCOMPARE(recovered.size(), 3);
        QCOMPARE(recovered.mid(1), (QByteArrayList{ first[0], second[0] }));
        // ...whose first message (the dummy event) is a pre-key message that
        // alice takes as her newest session with bob
        QCOMPARE(lastType(bobServer, alice), int(QOlmMessage::PreKey));
        QVERIFY(decryptFor(alice, bob, bobServer.requests.last().second));
        QCOMPARE(sessionIds(alice, bob)[0], recovered[0]);
        send(alice, bob, aliceServer, u"org.example.five"_s);
        QCOMPARE(lastType(aliceServer, bob), int(QOlmMessage::General));
        QVERIFY(decryptFor(bob, alice, aliceServer.requests.last().second));
        QCOMPARE(sessionIds(bob, alice)[0], recovered[0]);

        // One successful recovery per device and run: replaying synchronously
        // creates no second job
        const auto jobsAfterSuccess = pendingClaimJobs(bob).size();
        QVERIFY(!decryptFor(bob, alice, onOlder));
        QCOMPARE(pendingClaimJobs(bob).size(), jobsAfterSuccess);
        QCOMPARE(bobServer.count("/keys/claim"_L1), 3);

        // A separate connection run checks that empty replies are retryable
        // and that three failed logical claims exhaust the attempt budget
        MockServer alice7Server;
        MockServer bob7Server;
        auto* alice7 = makeConnection(u"@alice7:example.org"_s, u"ALICE7DEVICE"_s);
        auto* bob7 = makeConnection(u"@bob7:example.org"_s, u"BOB7DEVICE"_s);
        alice7->d->data->setBaseUrl(alice7Server.url());
        bob7->d->data->setBaseUrl(bob7Server.url());
        learnDeviceKeys(alice7, bob7);
        learnDeviceKeys(bob7, alice7);
        alice7Server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        bob7Server.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        serveOneTimeKey(alice7Server, bob7);
        send(alice7, bob7, alice7Server, u"org.example.budget"_s);
        const auto budgetReplay = alice7Server.requests.last().second;
        QVERIFY(decryptFor(bob7, alice7, budgetReplay));
        auto& bob7Encryption = *bob7->d->encryptionData;
        const auto budgetClaim = std::pair{ alice7->userId(), alice7->deviceId() };
        const auto budgetSessions = sessionIds(bob7, alice7);
        const auto budgetSent = bob7Server.count("/sendToDevice/"_L1);

        // Attempt 1: HTTP 200 with no one-time key
        bob7Server.replies.insert(u"/keys/claim"_s,
                                  QJsonObject{ { "one_time_keys"_L1, QJsonObject{} } });
        const auto jobsBeforeEmpty = pendingClaimJobs(bob7).size();
        QVERIFY(!decryptFor(bob7, alice7, budgetReplay));
        QCOMPARE(pendingClaimJobs(bob7).size(), jobsBeforeEmpty + 1);
        QVERIFY(waitForClaim(bob7, bob7Server, 1));
        QCOMPARE(bob7Encryption.recoveryClaimAttempts.value(budgetClaim), 1);
        QVERIFY(!bob7Encryption.triedDevices.contains(budgetClaim));
        QCOMPARE(sessionIds(bob7, alice7), budgetSessions);
        QCOMPARE(bob7Server.count("/sendToDevice/"_L1), budgetSent);

        // Attempt 2: the empty reply did not prevent this retry
        serveOneTimeKey(bob7Server, alice7);
        bob7Server.status = 500;
        const auto jobsBeforeBudgetHttpError = pendingClaimJobs(bob7).size();
        QVERIFY(!decryptFor(bob7, alice7, budgetReplay));
        QCOMPARE(pendingClaimJobs(bob7).size(), jobsBeforeBudgetHttpError + 1);
        QVERIFY(waitForClaim(bob7, bob7Server, 2));
        QCOMPARE(bob7Encryption.recoveryClaimAttempts.value(budgetClaim), 2);
        QVERIFY(!bob7Encryption.triedDevices.contains(budgetClaim));
        QCOMPARE(sessionIds(bob7, alice7), budgetSessions);
        QCOMPARE(bob7Server.count("/sendToDevice/"_L1), budgetSent);

        // Attempt 3: another failure exhausts the budget
        bob7Server.status = 200;
        bob7Server.replies.insert(u"/keys/claim"_s,
                                  QJsonObject{ { "one_time_keys"_L1, QJsonObject{} } });
        const auto jobsBeforeLastAttempt = pendingClaimJobs(bob7).size();
        QVERIFY(!decryptFor(bob7, alice7, budgetReplay));
        QCOMPARE(pendingClaimJobs(bob7).size(), jobsBeforeLastAttempt + 1);
        QVERIFY(waitForClaim(bob7, bob7Server, 3));
        QCOMPARE(bob7Encryption.recoveryClaimAttempts.value(budgetClaim), 3);
        QVERIFY(!bob7Encryption.triedDevices.contains(budgetClaim));
        QCOMPARE(sessionIds(bob7, alice7), budgetSessions);
        QCOMPARE(bob7Server.count("/sendToDevice/"_L1), budgetSent);

        // Further replays mark the device tried without creating a job. The
        // synchronous delta catches removal of the budget check immediately.
        const auto jobsAtBudget = pendingClaimJobs(bob7).size();
        QVERIFY(!decryptFor(bob7, alice7, budgetReplay));
        const auto jobsAfterBudgetReplay = pendingClaimJobs(bob7);
        // Capture the synchronous delta before draining an unexpected job, so
        // a mutation fails cleanly instead of tearing down an active request
        for (auto* job : jobsAfterBudgetReplay)
            job->abandon();
        QCoreApplication::processEvents();
        QCOMPARE(jobsAfterBudgetReplay.size(), jobsAtBudget);
        QVERIFY(bob7Encryption.triedDevices.contains(budgetClaim));
        QCOMPARE(bob7Encryption.recoveryClaimAttempts.value(budgetClaim), 3);
        QCOMPARE(bob7Server.count("/keys/claim"_L1), 3);
        QCOMPARE(sessionIds(bob7, alice7), budgetSessions);
        QCOMPARE(bob7Server.count("/sendToDevice/"_L1), budgetSent);
        QVERIFY(!decryptFor(bob7, alice7, budgetReplay));
        QCOMPARE(pendingClaimJobs(bob7).size(), jobsAtBudget);
        QCOMPARE(bob7Server.count("/keys/claim"_L1), 3);
    }

    void roomKeyAgainAfterNewOlmSession()
    {
        MockServer aliceServer, bobServer;
        auto* alice = makeConnection(u"@alice10:example.org"_s, u"ALICE10DEVICE"_s);
        auto* bob = makeConnection(u"@bob10:example.org"_s, u"BOB10DEVICE"_s);
        auto* carol = makeConnection(u"@carol10:example.org"_s, u"CAROL10DEVICE"_s);
        alice->d->data->setBaseUrl(aliceServer.url());
        alice->d->useEncryption = true;
        bob->d->data->setBaseUrl(bobServer.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(alice, carol);
        learnDeviceKeys(bob, alice);
        learnDeviceKeys(carol, alice);
        for (auto* server : { &aliceServer, &bobServer }) {
            server->replies.insert(u"/sendToDevice/"_s, QJsonObject{});
            server->replies.insert(u"/keys/upload"_s,
                                   QJsonObject{ { "one_time_key_counts"_L1, QJsonObject{} } });
        }
        aliceServer.replies.insert(u"/send/"_s, QJsonObject{ { "event_id"_L1, "$sent"_L1 } });
        const auto bodies = [](const MockServer& server, QLatin1String pathFragment) {
            QList<QJsonObject> result;
            for (const auto& [path, body] : server.requests)
                if (path.contains(pathFragment))
                    result.append(body);
            return result;
        };
        const auto sendToDevice = [](Connection* from, const Connection* to) {
            const auto future = from->sendEncryptedToDevices(
                u"org.example.x"_s, {}, { { to->userId(), { to->deviceId() } } });
            return QTest::qWaitFor([&future] { return future.isFinished(); })
                   && future.result().has_value() && future.result()->isEmpty();
        };
        const auto roomKeyFor = [](Connection* to, const Connection* from, const QJsonObject& body) {
            return eventCast<RoomKeyEvent>(decryptFor(to, from, body));
        };

        // Alice goes back to an older state of her Olm session with bob, so the
        // room key that she sends next is encrypted with a used message key
        serveOneTimeKey(aliceServer, bob);
        QVERIFY(sendToDevice(alice, bob));
        QVERIFY(decryptFor(bob, alice, aliceServer.requests.last().second));
        auto olderSessions = alice->database()->loadOlmSessions();
        QVERIFY(sendToDevice(alice, bob));
        QVERIFY(decryptFor(bob, alice, aliceServer.requests.last().second));
        alice->d->encryptionData->olmSessions = std::move(olderSessions);

        auto* room = makeEncryptedRoom(alice, u"!room10:example.org"_s,
                                       { bob->userId(), carol->userId() });
        QVERIFY(room && room->usesEncryption());
        serveOneTimeKey(aliceServer, carol);
        aliceServer.requests.clear();
        const auto post = [&](const QString& text, qsizetype expectedMessages) {
            room->postText(text);
            return QTest::qWaitFor([&] {
                return aliceServer.count("/send/m.room.encrypted/"_L1) == expectedMessages;
            });
        };
        QVERIFY(post(u"one"_s, 1));
        auto keyShares = bodies(aliceServer, "/sendToDevice/"_L1);
        QCOMPARE(keyShares.size(), 1);
        const auto carolsKey = roomKeyFor(carol, alice, keyShares[0]);
        QVERIFY(carolsKey);

        // Bob cannot decrypt the key and opens a new Olm session
        serveOneTimeKey(bobServer, alice);
        QVERIFY(!decryptFor(bob, alice, keyShares[0]));
        QVERIFY(QTest::qWaitFor([&bobServer] { return bobServer.count("/sendToDevice/"_L1) == 1; }));
        const auto dummy = decryptFor(alice, bob, bobServer.requests.last().second);
        QVERIFY(dummy);
        QCOMPARE(dummy->matrixType(), DummyEvent::TypeId);

        // The next message brings him, and only him, the same key at its current index
        QVERIFY(post(u"two"_s, 2));
        keyShares = bodies(aliceServer, "/sendToDevice/"_L1);
        QCOMPARE(keyShares.size(), 2);
        QCOMPARE(keyShares[1]["messages"_L1].toObject().keys(), QStringList{ bob->userId() });
        const auto bobsKey = roomKeyFor(bob, alice, keyShares[1]);
        QVERIFY(bobsKey);
        QCOMPARE(bobsKey->sessionId(), carolsKey->sessionId());
        auto inbound = QOlmInboundGroupSession::create(bobsKey->sessionKey());
        QVERIFY(inbound.has_value());
        const auto messages = bodies(aliceServer, "/send/m.room.encrypted/"_L1);
        QVERIFY(!inbound->decrypt(messages[0]["ciphertext"_L1].toString().toLatin1()).has_value());
        const auto second = inbound->decrypt(messages[1]["ciphertext"_L1].toString().toLatin1());
        QVERIFY(second.has_value());
        QCOMPARE(second->second, 1u);

        // A message on a session that alice knows already does not bring it again
        QVERIFY(sendToDevice(bob, alice));
        QVERIFY(decryptFor(alice, bob, bobServer.requests.last().second));
        QVERIFY(post(u"three"_s, 3));
        QCOMPARE(aliceServer.count("/sendToDevice/"_L1), 2);
    }

    void deleteConnectionDuringRecovery()
    {
        // Logging out deletes the connection, also while a recovery claim is
        // in flight (a wrong access shows with AddressSanitizer)
        MockServer aliceServer, bobServer;
        auto* alice = makeConnection(u"@alice9:example.org"_s, u"ALICE9DEVICE"_s);
        auto* bob = makeConnection(u"@bob9:example.org"_s, u"BOB9DEVICE"_s);
        alice->d->data->setBaseUrl(aliceServer.url());
        bob->d->data->setBaseUrl(bobServer.url());
        learnDeviceKeys(alice, bob);
        learnDeviceKeys(bob, alice);
        aliceServer.replies.insert(u"/sendToDevice/"_s, QJsonObject{});
        serveOneTimeKey(aliceServer, bob);
        const auto future = alice->sendEncryptedToDevices(u"org.example.x"_s, {}, { { bob->userId(), { bob->deviceId() } } });
        QVERIFY(QTest::qWaitFor([&future] { return future.isFinished(); }));
        const auto body = aliceServer.requests.last().second;
        QVERIFY(decryptFor(bob, alice, body));
        bobServer.holdNext = u"/keys/claim"_s;
        // A replay cannot be decrypted, which starts the recovery
        QVERIFY(!decryptFor(bob, alice, body));
        QVERIFY(QTest::qWaitFor([&bobServer] { return bobServer.held.size() == 1; }));
        QCOMPARE(bob->d->encryptionData->recoveryClaimsInFlight.size(), 1);
        delete bob;
        QCoreApplication::processEvents();
    }

    void stateAfter()
    {
        auto* c = makeConnection(u"@state:example.org"_s, u"STATEDEVICE"_s, false);
        const auto roomId = u"!state:example.org"_s;
        const auto type = u"org.example.state"_s;
        const auto stateEvent = [&type](const QString& id, int value) {
            return QJsonObject{ { "type"_L1, type },
                                { "state_key"_L1, ""_L1 },
                                { "event_id"_L1, id },
                                { "sender"_L1, "@carol:example.org"_L1 },
                                { "origin_server_ts"_L1, 1000 + value },
                                { "content"_L1, QJsonObject{ { "value"_L1, value } } } };
        };
        const auto sync = [c, &roomId](const QString& stateKey, const QJsonArray& state,
                                       const QJsonArray& timeline) {
            SyncData data;
            data.parseJson(QJsonObject{
                { "next_batch"_L1, "s1"_L1 },
                { "rooms"_L1,
                  QJsonObject{ { "join"_L1,
                                 QJsonObject{ { roomId,
                                                QJsonObject{ { stateKey, QJsonObject{ { "events"_L1, state } } },
                                                             { "timeline"_L1,
                                                               QJsonObject{ { "events"_L1, timeline } } } } } } } } } });
            c->onSyncSuccess(std::move(data));
            QCoreApplication::processEvents(); // rooms are updated queued
        };
        const auto current = [c, &roomId, &type] {
            const auto* event = c->room(roomId)->currentState().get(type, {});
            return event ? event->id() : QString();
        };

        // "state" is the state before the timeline
        sync(u"state"_s, { stateEvent(u"$1"_s, 1) }, { stateEvent(u"$2"_s, 2) });
        QCOMPARE(current(), u"$2"_s);
        // state_after wins over the timeline: with a fork in the room graph the
        // last event in the timeline is not always the current state
        sync(u"state_after"_s, { stateEvent(u"$3"_s, 3) }, { stateEvent(u"$4"_s, 4) });
        QCOMPARE(current(), u"$3"_s);
        // An empty state_after leaves the state as it is
        sync(u"state_after"_s, {}, { stateEvent(u"$5"_s, 5) });
        QCOMPARE(current(), u"$3"_s);
        QCOMPARE(c->room(roomId)->messageEvents().size(), 3);
    }
};

QTEST_GUILESS_MAIN(TestToDevice)
#include "testtodevice.moc"
