/* mdns.h  -  mDNS/DNS-SD library  -  Public Domain  -  2017 Mattias Jansson
 *
 * This library provides a cross-platform mDNS and DNS-SD library in C.
 * The implementation is based on RFC 6762 and RFC 6763.
 *
 * The latest source code is always available at
 *
 * https://github.com/mjansson/mdns
 *
 * This library is put in the public domain; you can redistribute it and/or modify it without any
 * restrictions.
 *
 */

#if (! defined(mdns_hpp_))
# define mdns_hpp_ /* Header guard */

# include <mdns_plusplusConfig.h>

# include <errno.h>
# include <iomanip>
# include <iostream>
# include <stdint.h>
# include <stddef.h>
# include <stdlib.h>
# include <string.h>
# include <fcntl.h>
# include <sstream>
# if defined(_WIN32)
#  include <Winsock2.h>
#  include <Ws2tcpip.h>
# else /* not defined(_WIN32) */
#  include <unistd.h>
#  include <sys/socket.h>
#  include <netinet/in.h>
# endif /* not defined(_WIN32) */

# define MDNS_INVALID_POS static_cast<size_t>(-1)

# define MDNS_STRING_CONST(ss)  (ss), (sizeof((ss)) - 1)
# define MDNS_STRING_ARGS(ss)   ss._str, ss._length
# define MDNS_STRING_FORMAT(ss) std::setw(static_cast<int>(ss._length)) << ss._str

# define MDNS_POINTER_OFFSET(pp, ofs)       reinterpret_cast<void *>(reinterpret_cast<char *>(pp) + static_cast<ptrdiff_t>(ofs))
# define MDNS_POINTER_OFFSET_CONST(pp, ofs) reinterpret_cast<const void *>(reinterpret_cast<const char *>(pp) + static_cast<ptrdiff_t>(ofs))
# define MDNS_POINTER_DIFF(aa, bb)          static_cast<size_t>(reinterpret_cast<const char *>(aa) - reinterpret_cast<const char *>(bb))

# define MDNS_PORT             5353
# define MDNS_UNICAST_RESPONSE 0x8000U
# define MDNS_CACHE_FLUSH      0x8000U
# define MDNS_MAX_SUBSTRINGS   64

# define MDNS_UNUSED_ARG_(var_)  mDNS::internal_::ignore_unused_variable_(var_)
# define MDNS_UNUSED_PARAM_(xx_) /* xx_ */
# define MDNS_UNUSED_VAR_(var_)  MDNS_UNUSED_ARG_(var_)

namespace mDNS
{
	// Suppresses 'unused variable' warnings.
	namespace internal_
	{
		template <typename Type_>
		void ignore_unused_variable_
			(const Type_ &)
		{
		} /* ignore_unused_variable_ */
	}; /* internal_ */

	enum record_type_t
	{
		kRecordTypeIgnore = 0,
		// Address
		kRecordTypeA = 1,
		// Domain Name pointer
		kRecordTypePTR = 12,
		// Arbitrary text string
		kRecordTypeTXT = 16,
		// IP6 Address [Thomson]
		kRecordTypeAAAA = 28,
		// Server Selection [RFC2782]
		kRecordTypeSRV = 33,
		// Any available records
		kRecordTypeANY = 255
	};

	enum entry_type_t
	{
		kEntryTypeQuestion = 0,
		kEntryTypeAnswer = 1,
		kEntryTypeAuthority = 2,
		kEntryTypeAdditional = 3
	};

	enum class_t
	{
		kClassTypeIn = 1,
		kClassTypeAny = 255
	};

	typedef uint16_t rtype_t_;
	typedef uint16_t rclass_t_;
	typedef uint32_t ttl_t_;
	typedef uint16_t leng_t_;
	typedef uint16_t count_t_;

	typedef bool (* record_callback_fn)
		(const int                  sock,
		 const struct sockaddr &    from,
		 const size_t               addrlen,
		 const entry_type_t         entry,
		 const uint16_t             query_id,
		 const rtype_t_             rtype,
		 const rclass_t_            rclass,
		 const ttl_t_               ttl,
		 const void *               data,
		 const size_t               size,
		 const size_t               name_offset,
		 const size_t               name_length,
		 const size_t               record_offset,
		 const size_t               record_length,
		 void *                     user_data);

# if defined(_WIN32)
	typedef int size_t_;
	typedef int ssize_t_;
# else /* not defined(_WIN32) */
	typedef size_t  size_t_;
	typedef ssize_t ssize_t_;
# endif /* not defined(_WIN32) */

	struct string_t
	{
		char *  _str;
		size_t  _length;

        string_t
            (const string_t &&  other);

        string_t
            (void);

        string_t &
        copy
            (const string_t &   other);

        void
        init
            (void);

        string_t &
        operator=
            (const string_t &&  other);

        bool
        operator==
            (const string_t &   other);

    };

	struct string_pair_t
	{
		size_t  _offset;
		size_t  _length;
		bool    _ref;
	};

	struct string_table_t
	{
		size_t  _offset[16];
		size_t  _count;
		size_t  _next;
	};

    struct record_a_t
    {
        struct sockaddr_in  _addr;

        record_a_t &
        copy
            (const record_a_t & other);

    };

    struct record_aaaa_t
    {
        struct sockaddr_in6 _addr;

        record_aaaa_t &
        copy
            (const record_aaaa_t & other);

    };

    struct record_ptr_t
    {
        string_t    _name;

        record_ptr_t &
        copy
            (const record_ptr_t & other);

    };

	struct record_srv_t
	{
		uint16_t    _priority;
		uint16_t    _weight;
		uint16_t    _port;
		string_t    _name;

        record_srv_t &
        copy
            (const record_srv_t & other);

	};

	struct record_txt_t
	{
		string_t    _key;
		string_t    _value;

        record_txt_t &
        copy
            (const record_txt_t &   other);

        record_txt_t &
        init
            (void);

	};

    union mdns_record_data
    {
        record_ptr_t    _ptr;
        record_srv_t    _srv;
        record_a_t      _a;
        record_aaaa_t   _aaaa;
        record_txt_t    _txt;

        mdns_record_data
            (void);

        mdns_record_data &
        init
            (void);

    };

	struct record_t
	{
		string_t            _name;
		record_type_t       _type;
        mdns_record_data    _data;
		rclass_t_           _rclass;
		ttl_t_              _ttl;

        record_t
            (void);

        record_t &
        copy
            (const record_t &   other);

        void
        init
            (void);

        record_t &
        operator=
            (const record_t &  other) = delete;

	};

	struct header_t
	{
		uint16_t    _queryId;
		uint16_t    _flags;
		count_t_    _questions;
		count_t_    _answerRrs;
		count_t_    _authorityRrs;
		count_t_    _additionalRrs;
	};

	// mDNS/DNS-SD public API

	//! Open and setup a IPv4 socket for mDNS/DNS-SD. To bind the socket to a specific interface, pass
	//! in the appropriate socket address in saddr, otherwise pass a null pointer for INADDR_ANY. To
	//! send one-shot discovery requests and queries pass a null pointer or set 0 as port to assign a
	//! random user level ephemeral port. To run discovery service listening for incoming discoveries
	//! and queries, you must set MDNS_PORT as port.
	int
	socket_open_ipv4
		(const struct sockaddr_in & saddr);

	//! Setup an already opened IPv4 socket for mDNS/DNS-SD. To bind the socket to a specific interface,
	//! pass in the appropriate socket address in saddr, otherwise pass a null pointer for INADDR_ANY.
	//! To send one-shot discovery requests and queries pass a null pointer or set 0 as port to assign a
	//! random user level ephemeral port. To run discovery service listening for incoming discoveries
	//! and queries, you must set MDNS_PORT as port.
	bool
	socket_setup_ipv4
		(const int                  sock,
		 const struct sockaddr_in & saddr);

	//! Open and setup a IPv6 socket for mDNS/DNS-SD. To bind the socket to a specific interface, pass
	//! in the appropriate socket address in saddr, otherwise pass a null pointer for in6addr_any. To
	//! send one-shot discovery requests and queries pass a null pointer or set 0 as port to assign a
	//! random user level ephemeral port. To run discovery service listening for incoming discoveries
	//! and queries, you must set MDNS_PORT as port.
	int
	socket_open_ipv6
		(const struct sockaddr_in6 & saddr);

	//! Setup an already opened IPv6 socket for mDNS/DNS-SD. To bind the socket to a specific interface,
	//! pass in the appropriate socket address in saddr, otherwise pass a null pointer for in6addr_any.
	//! To send one-shot discovery requests and queries pass a null pointer or set 0 as port to assign a
	//! random user level ephemeral port. To run discovery service listening for incoming discoveries
	//! and queries, you must set MDNS_PORT as port.
	bool
	socket_setup_ipv6
		(const int                   sock,
		 const struct sockaddr_in6 & saddr);

	//! Close a socket opened with mDNS::socket_open_ipv4 and mDNS::socket_open_ipv6.
	void
	socket_close
		(const int sock);

	//! Listen for incoming multicast DNS-SD and mDNS query requests. The socket should have been opened
	//! on port MDNS_PORT using one of the mdns open or setup socket functions. Buffer must be 32 bit
	//! aligned. Parsing is stopped when callback function returns false. Returns the number of
	//! queries parsed.
	size_t
	socket_listen
		(const int          sock,
		 void *             buffer,
		 const size_t       capacity,
		 record_callback_fn callback,
		 void *             user_data);

	//! Send a multicast DNS-SD reqeuest on the given socket to discover available services. Returns true
	//! on success, or false if error.
	bool
	discovery_send
		(const int sock);

	//! Receive unicast responses to a DNS-SD sent with mDNS::discovery_send. Any data will be piped to
	//! the given callback for parsing. Buffer must be 32 bit aligned. Parsing is stopped when callback
	//! function returns false. Returns the number of responses parsed.
	size_t
	discovery_recv
		(const int          sock,
		 void *             buffer,
		 const size_t       capacity,
		 record_callback_fn callback,
		 void *             user_data);

	//! Send a multicast mDNS query on the given socket for the given service name. The supplied buffer
	//! will be used to build the query packet and must be 32 bit aligned. The query ID can be set to
	//! non-zero to filter responses, however the RFC states that the query ID SHOULD be set to 0 for
	//! multicast queries. The query will request a unicast response if the socket is bound to an
	//! ephemeral port, or a multicast response if the socket is bound to mDNS port 5353. Returns the
	//! used query ID, or <0 if error.
	int
	query_send
		(const int              sock,
		 const record_type_t    type,
		 const char *           name,
		 const size_t           length,
		 void *                 buffer,
		 const size_t           capacity,
		 const uint16_t         query_id);

    //! Send a multicast mDNS query on the given socket for the given service name. The supplied buffer
    //! will be used to build the query packet and must be 32 bit aligned. The query ID can be set to
    //! non-zero to filter responses, however the RFC states that the query ID SHOULD be set to 0 for
    //! multicast queries. The query will request a unicast response if the socket is bound to an
    //! ephemeral port, or a multicast response if the socket is bound to mDNS port 5353. Returns the
    //! used query ID, or <0 if error.
    int
    query_send
        (const int              sock,
         const record_type_t    type,
         const std::string &    name,
         void *                 buffer,
         const size_t           capacity,
         const uint16_t         query_id);

	//! Receive unicast responses to a mDNS query sent with mDNS::discovery_recv, optionally filtering
	//! out any responses not matching the given query ID. Set the query ID to 0 to parse all responses,
	//! even if it is not matching the query ID set in a specific query. Any data will be piped to the
	//! given callback for parsing. Buffer must be 32 bit aligned. Parsing is stopped when callback
	//! function returns false. Returns the number of responses parsed.
	size_t
	query_recv
		(const int          sock,
		 void *             buffer,
		 const size_t       capacity,
		 record_callback_fn callback,
		 void *             user_data,
		 const int          only_query_id);

	//! Send a variable unicast mDNS query answer to any question with variable number of records to the
	//! given address. Use the top bit of the query class field (MDNS_UNICAST_RESPONSE) in the query
	//! received to determine if the answer should be sent unicast (bit set) or multicast (bit not set).
	//! Buffer must be 32 bit aligned. The record type and name should match the data from the query
	//! received. Returns true if success, or false if error.
	bool
	query_answer_unicast
		(const int              sock,
		 const void *           address,
		 const size_t           address_size,
		 void *                 buffer,
		 const size_t           capacity,
		 const uint16_t         query_id,
		 const record_type_t    record_type,
		 const char *           name,
		 const size_t           name_length,
		 const record_t &       answer,
		 const record_t *       authority,
		 const size_t           authority_count,
		 const record_t *       additional,
		 const size_t           additional_count);

    //! Send a variable unicast mDNS query answer to any question with variable number of records to the
    //! given address. Use the top bit of the query class field (MDNS_UNICAST_RESPONSE) in the query
    //! received to determine if the answer should be sent unicast (bit set) or multicast (bit not set).
    //! Buffer must be 32 bit aligned. The record type and name should match the data from the query
    //! received. Returns true if success, or false if error.
    bool
    query_answer_unicast
        (const int              sock,
         const void *           address,
         const size_t           address_size,
         void *                 buffer,
         const size_t           capacity,
         const uint16_t         query_id,
         const record_type_t    record_type,
         const std::string &    name,
         const record_t &       answer,
         const record_t *       authority,
         const size_t           authority_count,
         const record_t *       additional,
         const size_t           additional_count);

	//! Send a variable multicast mDNS query answer to any question with variable number of records. Use
	//! the top bit of the query class field (MDNS_UNICAST_RESPONSE) in the query received to determine
	//! if the answer should be sent unicast (bit set) or multicast (bit not set). Buffer must be 32 bit
	//! aligned. Returns true if success, or false if error.
	bool
	query_answer_multicast
		(const int          sock,
		 void *             buffer,
		 const size_t       capacity,
		 const record_t &   answer,
		 const record_t *   authority,
		 const size_t       authority_count,
		 const record_t *   additional,
		 const size_t       additional_count);

	//! Send a variable multicast mDNS announcement (as an unsolicited answer) with variable number of
	//! records. Buffer must be 32 bit aligned. Returns 0 if success, or <0 if error. Use this on service
	//! startup to announce your instance to the local network.
	bool
	announce_multicast
		(const int          sock,
		 void *             buffer,
		 const size_t       capacity,
		 const record_t &   answer,
		 const record_t *   authority,
		 const size_t       authority_count,
		 const record_t *   additional,
		 const size_t       additional_count);

    bool
    answer_multicast_rclass_ttl
        (const int          sock,
         void *             buffer,
         const size_t       capacity,
         const rclass_t_    rclass,
         const record_t &   answer,
         const record_t *   authority,
         const size_t       authority_count,
         const record_t *   additional,
         const size_t       additional_count,
         const ttl_t_       ttl);

    //! Send a variable multicast mDNS announcement. Use this on service end for removing the resource
	//! from the local network. The records must be identical to the according announcement.
	bool
	goodbye_multicast
		(const int          sock,
		 void *             buffer,
		 const size_t       capacity,
		 const record_t &   answer,
		 const record_t *   authority,
		 const size_t       authority_count,
		 const record_t *   additional,
		 const size_t       additional_count);

	// Parse records functions

	//! Parse an A record, returns the IPv4 address in the record
	void
	record_parse_a
		(const void *           buffer,
		 const size_t           size,
		 const size_t           offset,
		 const size_t           length,
		 struct sockaddr_in &   addr);

	//! Parse an AAAA record, returns the IPv6 address in the record
	void
	record_parse_aaaa
		(const void *           buffer,
		 const size_t           size,
		 const size_t           offset,
		 const size_t           length,
		 struct sockaddr_in6 &  addr);

    //! Parse a PTR record, returns the name in the record
    string_t
    record_parse_ptr
        (const void *   buffer,
         const size_t   size,
         const size_t   offset,
         const size_t   length,
         char *         strbuffer,
         const size_t   capacity);

    //! Parse a SRV record, returns the priority, weight, port and name in the record
    record_srv_t
    record_parse_srv
        (const void *   buffer,
         const size_t   size,
         const size_t   offset,
         const size_t   length,
         char *         strbuffer,
         const size_t   capacity);

	//! Parse a TXT record, returns the number of key=value records parsed and stores the key-value
	//! pairs in the supplied buffer
	size_t
	record_parse_txt
		(const void *   buffer,
		 const size_t   size,
		 const size_t   offset,
		 const size_t   length,
		 record_txt_t * records,
		 const size_t   capacity);

    // Auxiliary functions

    string_t
    make_string
        (const char * inString,
         const size_t inLength);

    string_t
    make_string
        (const char * inString);

    string_t
    make_string
        (const string_t &   inString);

    string_t
    make_string
        (const std::string &    inString);

    void
    release_string
        (string_t & inString);

    string_t
    string_extract
        (const void *   buffer,
         const size_t   size,
         size_t &       offset,
         char *         str,
         const size_t   capacity);

    std::string
    string_to_std_string
        (const string_t &   inString);

}; /* mDNS */

#endif // not defined(mdns_hpp_)
