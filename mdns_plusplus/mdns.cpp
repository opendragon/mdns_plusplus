/* mdns.cpp  -  mDNS/DNS-SD library  -  Public Domain  -  2017 Mattias Jansson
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

#include <mdns.hpp>

#define MAX_PER_LINE    32

#if defined(__APPLE__)
# pragma clang diagnostic push
# pragma clang diagnostic ignored "-Wunused-function"
#endif // defined(__APPLE__)
static void
mdns_dump_memory
    (const std::string &    where,
     const void *           raw,
     const size_t           size)
{
    auto                rawAsUint(reinterpret_cast<const uint8_t *>(raw));
    int                 count(0);
    char                buff[MAX_PER_LINE + 2];
    std::ostringstream  outString;

    outString << "\n---------- " << where << "\nSize = " << size << " (0x" << std::hex << size << std::dec << ")\n";
    if (0 < size)
    {
        outString << "0x0000 | ";
    }
    auto    reduced(std::min(size, static_cast<size_t>(256)));

    for (size_t ii(0); ii < reduced; ++ii, ++count)
    {
        auto    value(rawAsUint[ii]);

        if (MAX_PER_LINE == count)
        {
            buff[count] = 0;
            count = 0;
            outString << "| " << buff << "\n0x" << std::hex << std::setw(4) << std::setfill('0') << ii << " | " << std::dec;
        }
        outString << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(value) << std::dec << " ";
        if (isprint(value))
        {
            buff[count] = static_cast<char>(value);
        }
        else
        {
            buff[count] = '.';
        }
    }
    if (0 < count)
    {
        buff[count] = 0;
        for (size_t ii(count); ii < MAX_PER_LINE; ++ii)
        {
            outString << "   ";
        }
        outString << "| " << buff << "\n";
    }
    outString << "---------- " << where << "\n";
    std::cerr << outString.str();
}
#if defined(__APPLE__)
# pragma clang diagnostic pop
#endif // defined(__APPLE__)

mDNS::mdns_record_data::mdns_record_data
    (void)
{
    init();
}

mDNS::mdns_record_data &
mDNS::mdns_record_data::init
    (void)
{
    memset(reinterpret_cast<void *>(this), 0, sizeof(*this));
    return *this;
}

mDNS::record_a_t &
mDNS::record_a_t::copy
    (const record_a_t & other)
{
    memcpy(&_addr, &other._addr, sizeof(_addr));
    return *this;
}

mDNS::record_aaaa_t &
mDNS::record_aaaa_t::copy
    (const record_aaaa_t & other)
{
    memcpy(&_addr, &other._addr, sizeof(_addr));
    return *this;
}

mDNS::record_ptr_t &
mDNS::record_ptr_t::copy
    (const record_ptr_t & other)
{
    _name.copy(other._name);
    return *this;
}

mDNS::record_srv_t &
mDNS::record_srv_t::copy
    (const record_srv_t & other)
{
    _name.copy(other._name);
    _priority = other._priority;
    _weight = other._weight;
    _port = other._port;
    return *this;
}

mDNS::record_t::record_t
    (void)
{
    init();
}

mDNS::record_t &
mDNS::record_t::copy
    (const record_t &   other)
{
    _data.init();
    _name.copy(other._name);
    _type = other._type;
    _rclass = other._rclass;
    _ttl = other._ttl;
    switch (_type)
    {
        case kRecordTypeA :
            _data._a.copy(other._data._a);
            break;

        case kRecordTypePTR :
            _data._ptr.copy(other._data._ptr);
            break;

        case kRecordTypeTXT :
            _data._txt.copy(other._data._txt);
            break;

        case kRecordTypeAAAA :
            _data._aaaa.copy(other._data._aaaa);
            break;

        case kRecordTypeSRV :
            _data._srv.copy(other._data._srv);
            break;

        default :
            break;

    }
    return *this;
}

void
mDNS::record_t::init
    (void)
{
    _name.init();
    _type = kRecordTypeIgnore;
    _data.init();
    _rclass = _ttl = 0;
}

mDNS::record_txt_t &
mDNS::record_txt_t::copy
    (const record_txt_t &   other)
{
    _key.copy(other._key);
    _value.copy(other._value);
    return *this;
}

mDNS::record_txt_t &
mDNS::record_txt_t::init
    (void)
{
    _key.init();
    _value.init();
    return *this;
}

mDNS::string_t::string_t
    (const string_t &&  other) :
        _str(std::move(other._str)), _length(std::move(other._length))
{
}

mDNS::string_t::string_t
    (void)
{
    init();
}

mDNS::string_t &
mDNS::string_t::copy
    (const string_t &   other)
{
    _str = strndup(other._str, other._length);
    _length = other._length;
    _str[_length] = 0;
    return *this;
}

void
mDNS::string_t::init
    (void)
{
    _str = nullptr;
    _length = 0;
}

mDNS::string_t &
mDNS::string_t::operator=
    (const string_t &&  other)
{
    if (this != &other)
    {
        _str = std::move(other._str);
        _length = std::move(other._length);
    }
    return  *this;
}

bool
mDNS::string_t::operator==
    (const string_t &   other)
{
    if (nullptr == _str)
    {
        return (nullptr == other._str);
        
    }
    if (nullptr == other._str)
    {
        return false;

    }
    return (_length == other._length) && (0 == strncmp(_str, other._str, _length));
}





















namespace mDNSPrivate
{

    static bool
    string_equal
        (const void *   buffer_lhs,
         const size_t   size_lhs,
         size_t &       ofs_lhs,
         const void *   buffer_rhs,
         const size_t   size_rhs,
         size_t &       ofs_rhs);

    static size_t
    string_find
        (const char *   str,
         const size_t   length,
         const char     cc,
         const size_t   offset);

    static void *
    string_make
        (const void *           buffer,
         const size_t           capacity,
         void *                 data,
         const char *           name,
         const size_t           length,
         mDNS::string_table_t & string_table);

    static void *
    string_make
        (const void *   buffer,
         const size_t   capacity,
         void *         data,
         const char *   name,
         const size_t   length);

    static void *
    string_make
        (const void *           buffer,
         const size_t           capacity,
         void *                 data,
         const std::string &    name,
         mDNS::string_table_t & string_table);

    static void *
    string_make
        (const void *           buffer,
         const size_t           capacity,
         void *                 data,
         const std::string &    name);

    static bool
    string_skip
        (const void *   buffer,
         const size_t   size,
         size_t &       offset);

    static size_t
    string_table_find
        (const mDNS::string_table_t &   string_table,
         const void *                   buffer,
         const size_t                   capacity,
         const char *                   str,
         const size_t                   first_length,
         const size_t                   total_length);

}; /* mDNSPrivate */

static const uint8_t mdns_services_query[] =
{
    // Query ID
    0x00, 0x00,
    // Flags
    0x00, 0x00,
    // 1 question
    0x00, 0x01,
    // No answer, authority or additional RRs
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // _services._dns-sd._udp.local.
    0x09, '_', 's', 'e', 'r', 'v', 'i', 'c', 'e', 's', 0x07, '_', 'd', 'n', 's', '-', 's', 'd',
    0x04, '_', 'u', 'd', 'p', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00,
    // PTR record
    0x00, mDNS::kRecordTypePTR,
    // QU (unicast response) and class IN
    0x80, mDNS::kClassTypeIn
};

static bool
mdns_is_string_ref
    (const uint8_t val)
{
    return (0x00C0 == (val & 0x00C0));
}

static uint16_t
mdns_ntohs
    (const void *   data)
{
    uint16_t    aligned;

    memcpy(&aligned, data, sizeof(aligned));
    return ntohs(aligned);
}

static mDNS::string_pair_t
mdns_get_next_substring
    (const void * rawdata,
     const size_t size,
     const size_t offset)
{
    auto                work_offset(offset);
    auto                buffer(reinterpret_cast<const uint8_t *>(rawdata));
    mDNS::string_pair_t pair = { MDNS_INVALID_POS, 0, false };

    if (work_offset >= size)
    {
        return pair;

    }
    if (0 == buffer[work_offset])
    {
        pair._offset = work_offset;
        return pair;

    }
    int recursion(0);

    while (mdns_is_string_ref(buffer[work_offset]))
    {
        if (size < (work_offset + sizeof(uint16_t)))
        {
            return pair;

        }
        work_offset = (mdns_ntohs(MDNS_POINTER_OFFSET_CONST(buffer, work_offset)) & 0x3fff);
        if (work_offset >= size)
        {
            return pair;

        }
        pair._ref = true;
        if (16 < ++recursion)
        {
            return pair;

        }
    }
    auto    length(static_cast<size_t>(buffer[work_offset++]));

    if (size < (work_offset + length))
    {
        return pair;

    }
    pair._offset = work_offset;
    pair._length = length;
    return pair;
}

#if defined(_WIN32)
# if defined(_MSC_BUILD)
#  define strncasecmp   _strnicmp
# else /* not defined(_MSC_BUILD) */
#  if (! defined(strncasecmp))
#   define strncasecmp  strnicmp
#  endif /* not defined(strncasecmp) */
# endif /* not defined(_MSC_BUILD) */
#endif /* defined(_WIN32) */
static bool
mDNSPrivate::string_equal
    (const void * buffer_lhs,
     const size_t size_lhs,
     size_t &     ofs_lhs,
     const void * buffer_rhs,
     const size_t size_rhs,
     size_t &     ofs_rhs)
{
    size_t              lhs_cur(ofs_lhs);
    size_t              rhs_cur(ofs_rhs);
    size_t              lhs_end(MDNS_INVALID_POS);
    size_t              rhs_end(MDNS_INVALID_POS);
    mDNS::string_pair_t lhs_substr;
    unsigned int        counter(0);

    do
    {
        mDNS::string_pair_t rhs_substr;

        lhs_substr = mdns_get_next_substring(buffer_lhs, size_lhs, lhs_cur);
        rhs_substr = mdns_get_next_substring(buffer_rhs, size_rhs, rhs_cur);
        if ((MDNS_INVALID_POS == lhs_substr._offset) || (MDNS_INVALID_POS == rhs_substr._offset) ||
            (MDNS_MAX_SUBSTRINGS < counter++))
        {
            return false;

        }
        if (lhs_substr._length != rhs_substr._length)
        {
            return false;

        }
        if (0 != strncasecmp(reinterpret_cast<const char *>(MDNS_POINTER_OFFSET_CONST(buffer_rhs, rhs_substr._offset)),
                             reinterpret_cast<const char *>(MDNS_POINTER_OFFSET_CONST(buffer_lhs, lhs_substr._offset)),
                             rhs_substr._length))
        {
            return false;

        }
        if (lhs_substr._ref && (MDNS_INVALID_POS == lhs_end))
        {
            lhs_end = lhs_cur + 2;
        }
        if (rhs_substr._ref && (MDNS_INVALID_POS == rhs_end))
        {
            rhs_end = rhs_cur + 2;
        }
        lhs_cur = lhs_substr._offset + lhs_substr._length;
        rhs_cur = rhs_substr._offset + rhs_substr._length;
    }
    while (0 != lhs_substr._length);
    if (MDNS_INVALID_POS == lhs_end)
    {
        lhs_end = lhs_cur + 1;
    }
    ofs_lhs = lhs_end;
    if (MDNS_INVALID_POS == rhs_end)
    {
        rhs_end = rhs_cur + 1;
    }
    ofs_rhs = rhs_end;
    return true;
}
#if defined(_WIN32)
# undef strncasecmp
#endif /* defined(_WIN32) */

static size_t
mDNSPrivate::string_find
    (const char * str,
     const size_t length,
     const char   cc,
     const size_t offset)
{
    if (offset >= length)
    {
        return MDNS_INVALID_POS;

    }
    if (nullptr != str)
    {
        auto    found(memchr(str + offset, cc, length - offset));

        if (nullptr != found)
        {
            return MDNS_POINTER_DIFF(found, str);

        }
    }
    return MDNS_INVALID_POS;
}

static void *
mdns_htons
    (void *         data,
     const uint16_t val)
{
    uint16_t    work_val(htons(val));

    memcpy(data, &work_val, sizeof(work_val));
    return MDNS_POINTER_OFFSET(data, sizeof(work_val));
}

static void *
mdns_string_make_ref
    (void *         data,
     const size_t   capacity,
     const size_t   ref_offset)
{
    if (sizeof(uint16_t) > capacity)
    {
        return nullptr;

    }
    return mdns_htons(data, 0xC000 | static_cast<uint16_t>(ref_offset));
}

static void
mdns_string_table_add
    (mDNS::string_table_t & string_table,
     const size_t           offset)
{
    string_table._offset[string_table._next] = offset;
    size_t  table_capacity(sizeof(string_table._offset) / sizeof(*string_table._offset));

    if (++string_table._count > table_capacity)
    {
        string_table._count = table_capacity;
    }
    if (++string_table._next >= table_capacity)
    {
        string_table._next = 0;
    }
}

static void *
mDNSPrivate::string_make
    (const void *           buffer,
     const size_t           capacity,
     void *                 data,
     const char *           name,
     const size_t           length,
     mDNS::string_table_t & string_table)
{
    if (0 < length)
    {
        auto    work_length(length);
        size_t  last_pos(0);
        size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));

        if ('.' == name[work_length - 1])
        {
            --work_length;
        }
        while (last_pos < work_length)
        {
            auto    pos(mDNSPrivate::string_find(name, work_length, '.', last_pos));
            size_t  sub_length(((pos != MDNS_INVALID_POS) ? pos : work_length) - last_pos);
            size_t  total_length(work_length - last_pos);
            size_t  ref_offset(mDNSPrivate::string_table_find(string_table, buffer, capacity,
                                                         reinterpret_cast<char *>(const_cast<void *>(MDNS_POINTER_OFFSET_CONST(name, last_pos))),
                                                         sub_length, total_length));

            if (ref_offset != MDNS_INVALID_POS)
            {
                return mdns_string_make_ref(data, remain, ref_offset);

            }
            if (remain <= (sub_length + 1))
            {
                return nullptr;

            }
            *reinterpret_cast<unsigned char *>(data) = static_cast<unsigned char>(sub_length);
            memcpy(MDNS_POINTER_OFFSET(data, 1), name + last_pos, sub_length);
            mdns_string_table_add(string_table, MDNS_POINTER_DIFF(data, buffer));
            data = MDNS_POINTER_OFFSET(data, sub_length + 1);
            last_pos = ((pos != MDNS_INVALID_POS) ? (pos + 1) : work_length);
            remain = capacity - MDNS_POINTER_DIFF(data, buffer);
        }
        if (0 == remain)
        {
            return nullptr;

        }
        *reinterpret_cast<unsigned char *>(data) = 0;
        return MDNS_POINTER_OFFSET(data, 1);
    }
    else
    {
        return nullptr;
    }
}

static void *
mDNSPrivate::string_make
    (const void * buffer,
     const size_t capacity,
     void *       data,
     const char * name,
     const size_t length)
{
    if (0 < length)
    {
        auto    work_length(length);
        size_t  last_pos(0);
        size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));

        if ('.' == name[work_length - 1])
        {
            --work_length;
        }
        while (last_pos < work_length)
        {
            auto    pos(mDNSPrivate::string_find(name, work_length, '.', last_pos));
            size_t  sub_length(((pos != MDNS_INVALID_POS) ? pos : work_length) - last_pos);

            if (remain <= (sub_length + 1))
            {
                return nullptr;

            }
            *reinterpret_cast<unsigned char *>(data) = static_cast<unsigned char>(sub_length);
            memcpy(MDNS_POINTER_OFFSET(data, 1), name + last_pos, sub_length);
            data = MDNS_POINTER_OFFSET(data, sub_length + 1);
            last_pos = ((pos != MDNS_INVALID_POS) ? (pos + 1) : work_length);
            remain = capacity - MDNS_POINTER_DIFF(data, buffer);
        }
        if (0 == remain)
        {
            return nullptr;

        }
        *reinterpret_cast<unsigned char *>(data) = 0;
        return MDNS_POINTER_OFFSET(data, 1);
    }
    else
    {
        return nullptr;
    }
}

static void *
mDNSPrivate::string_make
    (const void *           buffer,
     const size_t           capacity,
     void *                 data,
     const std::string &    name,
     mDNS::string_table_t & string_table)
{
    auto    length(name.length());

    if (0 < length)
    {
        auto    work_length(length);
        size_t  last_pos(0);
        size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));
        auto    str(name.c_str());

        if ('.' == str[work_length - 1])
        {
            --work_length;
        }
        while (last_pos < work_length)
        {
            auto    pos(mDNSPrivate::string_find(str, work_length, '.', last_pos));
            size_t  sub_length(((pos != MDNS_INVALID_POS) ? pos : work_length) - last_pos);
            size_t  total_length(work_length - last_pos);
            auto    ref_offset(mDNSPrivate::string_table_find(string_table, buffer, capacity,
                                                         reinterpret_cast<char *>(const_cast<void *>(MDNS_POINTER_OFFSET_CONST(str, last_pos))),
                                                         sub_length, total_length));

            if (ref_offset != MDNS_INVALID_POS)
            {
                return mdns_string_make_ref(data, remain, ref_offset);

            }
            if (remain <= (sub_length + 1))
            {
                return nullptr;

            }
            *reinterpret_cast<unsigned char *>(data) = static_cast<unsigned char>(sub_length);
            memcpy(MDNS_POINTER_OFFSET(data, 1), str + last_pos, sub_length);
            mdns_string_table_add(string_table, MDNS_POINTER_DIFF(data, buffer));
            data = MDNS_POINTER_OFFSET(data, sub_length + 1);
            last_pos = ((pos != MDNS_INVALID_POS) ? (pos + 1) : work_length);
            remain = capacity - MDNS_POINTER_DIFF(data, buffer);
        }
        if (0 == remain)
        {
            return nullptr;

        }
        *reinterpret_cast<unsigned char *>(data) = 0;
        return MDNS_POINTER_OFFSET(data, 1);

    }
    return nullptr;
}

static void *
mDNSPrivate::string_make
    (const void *           buffer,
     const size_t           capacity,
     void *                 data,
     const std::string &    name)
{
    auto    length(name.length());

    if (0 < length)
    {
        auto    work_length(length);
        size_t  last_pos(0);
        size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));
        auto    str(name.c_str());

        if ('.' == name[work_length - 1])
        {
            --work_length;
        }
        while (last_pos < work_length)
        {
            auto    pos(mDNSPrivate::string_find(str, work_length, '.', last_pos));
            size_t  sub_length(((pos != MDNS_INVALID_POS) ? pos : work_length) - last_pos);

            if (remain <= (sub_length + 1))
            {
                return nullptr;

            }
            *reinterpret_cast<unsigned char *>(data) = static_cast<unsigned char>(sub_length);
            memcpy(MDNS_POINTER_OFFSET(data, 1), str + last_pos, sub_length);
            data = MDNS_POINTER_OFFSET(data, sub_length + 1);
            last_pos = ((pos != MDNS_INVALID_POS) ? (pos + 1) : work_length);
            remain = capacity - MDNS_POINTER_DIFF(data, buffer);
        }
        if (0 == remain)
        {
            return nullptr;

        }
        *reinterpret_cast<unsigned char *>(data) = 0;
        return MDNS_POINTER_OFFSET(data, 1);
    }
    return nullptr;
}

static bool
mDNSPrivate::string_skip
    (const void * buffer,
     const size_t size,
     size_t &     offset)
{
    auto                cur(offset);
    mDNS::string_pair_t substr;
    unsigned int        counter(0);

    do
    {
        substr = mdns_get_next_substring(buffer, size, cur);
        if ((MDNS_INVALID_POS == substr._offset) || (MDNS_MAX_SUBSTRINGS < counter++))
        {
            return false;

        }
        if (substr._ref)
        {
            offset = cur + sizeof(uint16_t);
            return true;

        }
        cur = substr._offset + substr._length;
    }
    while (0 != substr._length);
    offset = cur + 1;
    return true;
}

static size_t
mDNSPrivate::string_table_find
    (const mDNS::string_table_t & string_table,
     const void *                 buffer,
     const size_t                 capacity,
     const char *                 str,
     const size_t                 first_length,
     const size_t                 total_length)
{
    for (size_t istr(0); istr < string_table._count; ++istr)
    {
        if (string_table._offset[istr] >= capacity)
        {
            continue;

        }
        size_t  offset(0);
        auto    sub_string(mdns_get_next_substring(buffer, capacity, string_table._offset[istr]));

        if ((0 == sub_string._length) || (sub_string._length != first_length))
        {
            continue;

        }
        if (0 != memcmp(str, MDNS_POINTER_OFFSET_CONST(buffer, sub_string._offset), sub_string._length))
        {
            continue;

        }
        // Initial substring matches, now match all remaining substrings
        for (offset += first_length + 1; offset < total_length; )
        {
            auto    dot_pos(mDNSPrivate::string_find(str, total_length, '.', offset));

            if (MDNS_INVALID_POS == dot_pos)
            {
                dot_pos = total_length;
            }
            size_t  current_length(dot_pos - offset);

            sub_string = mdns_get_next_substring(buffer, capacity, sub_string._offset + sub_string._length);
            if ((0 == sub_string._length) || (sub_string._length != current_length))
            {
                break;

            }
            if (0 != memcmp(str + offset, MDNS_POINTER_OFFSET_CONST(buffer, sub_string._offset), sub_string._length))
            {
                break;

            }
            offset = dot_pos + 1;
        }
        // Return reference offset if entire string matches
        if (offset >= total_length)
        {
            return string_table._offset[istr];

        }
    }
    return MDNS_INVALID_POS;
}

static uint32_t
mdns_ntohl
    (const void *   data)
{
    uint32_t    aligned;

    memcpy(&aligned, data, sizeof(aligned));
    return ntohl(aligned);
}




static size_t
mdns_records_parse
    (const int                sock,
     const struct sockaddr &  from,
     const size_t             addrlen,
     const void *             buffer,
     const size_t             size,
     size_t &                 offset,
     const mDNS::entry_type_t type,
     const uint16_t           query_id,
     const size_t             records,
     mDNS::record_callback_fn callback,
     void *                   user_data)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mdns_records_parse enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    size_t  parsed(0);

    for (size_t ii(0); ii < records; ++ii)
    {
        auto    name_offset(offset);

        mDNSPrivate::string_skip(buffer, size, offset);
        if ((offset + (sizeof(mDNS::rtype_t_) + sizeof(mDNS::rclass_t_) + sizeof(mDNS::ttl_t_) +sizeof(mDNS::leng_t_))) > size)
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mdns_records_parse exit: " << parsed << "\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            return parsed;

        }
        size_t          name_length(offset - name_offset);
        auto            data(reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET_CONST(buffer, offset)));
        mDNS::rtype_t_  rtype(mdns_ntohs(data++));
        mDNS::rclass_t_ rclass(mdns_ntohs(data++));
        mDNS::ttl_t_    ttl(mdns_ntohl(data++));

        data++; // Adjust for the size of the ttl field */
        mDNS::leng_t_   length(mdns_ntohs(data++));

        offset += (sizeof(rtype) + sizeof(rclass) + sizeof(ttl) + sizeof(length));
        if (static_cast<size_t>(length) <= (size - offset))
        {
            ++parsed;
            if ((nullptr != callback) &&
                (! callback(sock, from, addrlen, type, query_id, rtype, rclass, ttl, buffer, size, name_offset, name_length,
                            offset, length, user_data)))
            {
                break;

            }
        }
        offset += length;
    }
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mdns_records_parse exit: " << parsed << "\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    return parsed;
}

size_t
mDNS::discovery_recv
    (const int          sock,
     void *             buffer,
     const size_t       capacity,
     record_callback_fn callback,
     void *             user_data)
{
    struct sockaddr_in6 addr;
    auto &              saddr(reinterpret_cast<struct sockaddr &>(addr));
    socklen_t           addrlen(sizeof(addr));

    memset(&addr, 0, sizeof(addr));
#if defined(__APPLE__)
    saddr.sa_len = sizeof(addr);
#endif /* defined(__APPLE__) */
    mDNS::ssize_t_ ret(recvfrom(sock, reinterpret_cast<char *>(buffer), static_cast<mDNS::size_t_>(capacity), 0, &saddr, &addrlen));

    if (0 >= ret)
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::discovery_recv exit: recvfrom() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return 0;

    }
    auto        data_size(static_cast<size_t>(ret));
    size_t      records(0);
    auto        data(reinterpret_cast<const uint16_t *>(buffer));
    uint16_t    query_id(mdns_ntohs(data++));
    uint16_t    flags(mdns_ntohs(data++));
    count_t_    questions(mdns_ntohs(data++));
    count_t_    answer_rrs(mdns_ntohs(data++));
    count_t_    authority_rrs(mdns_ntohs(data++));
    count_t_    additional_rrs(mdns_ntohs(data++));

    // According to RFC 6762 the query ID MUST match the sent query ID (which is 0 in our case)
    if ((0 != query_id) || (flags != 0x8400))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::discovery_recv exit: unexpected reply\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return 0;  // Not a reply to our question

    }
    // It seems some implementations do not fill the correct questions field,
    // so ignore this check for now and only validate answer string
    /*
    if (questions != 1)
    {
        return 0;

    }
    */
    for (int ii(0); ii < questions; ++ii)
    {
        auto    ofs(MDNS_POINTER_DIFF(data, buffer));
        size_t  verify_ofs(12);

        // Verify it's our question, _services._dns-sd._udp.local.
        if (! mDNSPrivate::string_equal(buffer, data_size, ofs, mdns_services_query, sizeof(mdns_services_query), verify_ofs))
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::discovery_recv exit: question mismatch\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            return 0;

        }
        data = reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET(buffer, ofs));
        mDNS::rtype_t_  rtype(mdns_ntohs(data++));
        mDNS::rclass_t_ rclass(mdns_ntohs(data++));

        // Make sure we get a reply based on our PTR question for class IN
        if ((rtype != kRecordTypePTR) || ((rclass & 0x7FFF) != kClassTypeIn))
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::discovery_recv exit: mismatched reply\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            return 0;

        }
    }
    for (int ii(0); ii < answer_rrs; ++ii)
    {
        auto    ofs(MDNS_POINTER_DIFF(data, buffer));
        size_t  verify_ofs(12);
        // Verify it's an answer to our question, _services._dns-sd._udp.local.
        auto    name_offset(ofs);
        auto    is_answer(mDNSPrivate::string_equal(buffer, data_size, ofs, mdns_services_query, sizeof(mdns_services_query), verify_ofs));
        size_t  name_length(ofs - name_offset);

        if ((ofs + (sizeof(mDNS::rtype_t_) + sizeof(mDNS::rclass_t_) + sizeof(mDNS::ttl_t_) + sizeof(mDNS::leng_t_))) > data_size)
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::discovery_recv exit: insufficient room\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            return records;

        }
        data = reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET(buffer, ofs));
        mDNS::rtype_t_  rtype(mdns_ntohs(data++));
        mDNS::rclass_t_ rclass(mdns_ntohs(data++));
        mDNS::ttl_t_    ttl(mdns_ntohl(data++));

        data++; // Adjust for the size of the ttl field */
        mDNS::leng_t_ length(mdns_ntohs(data++));

        if (static_cast<size_t>(length) > (data_size - ofs))
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::discovery_recv exit: length too great\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            return 0;

        }
        if (is_answer)
        {
            ++records;
            ofs = MDNS_POINTER_DIFF(data, buffer);
            if ((nullptr != callback) &&
                (! callback(sock, saddr, addrlen, kEntryTypeAnswer, query_id, rtype, rclass, ttl, buffer, data_size, name_offset,
                            name_length, ofs, length, user_data)))
            {
#if defined(mdns_plusplus_LogActivity)
                std::cerr << "mDNS::discovery_recv exit: callback() failure\n";
#endif /* defined(mdns_plusplus_LogActivity) */
                return records;

            }
        }
        data = reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET_CONST(data, length));
    }
    auto    total_records(records);
    auto    offset(MDNS_POINTER_DIFF(data, buffer));

    records = mdns_records_parse(sock, saddr, addrlen, buffer, data_size, offset, kEntryTypeAuthority, query_id, authority_rrs,
                                 callback, user_data);
    total_records += records;
    if (records != static_cast<size_t>(authority_rrs))
    {
        return total_records;

    }
    records = mdns_records_parse(sock, saddr, addrlen, buffer, data_size, offset, kEntryTypeAdditional, query_id, additional_rrs,
                                 callback, user_data);
    total_records += records;
    if (records != static_cast<size_t>(additional_rrs))
    {
        return total_records;

    }
    return total_records;
}

static mDNS::count_t_
mdns_answer_get_record_count
    (const mDNS::record_t * records,
     const size_t           record_count)
{
    // TXT records will be coalesced into one record
    mDNS::count_t_ total_count(0);
    mDNS::count_t_ txt_record(0);

    for (size_t irec(0); irec < record_count; ++irec)
    {
        if (mDNS::kRecordTypeTXT == records[irec]._type)
        {
            txt_record = 1;
        }
        else
        {
            ++total_count;
        }
    }
    return total_count + txt_record;
}

static void
mdns_record_update_rclass_ttl
    (mDNS::record_t &      record,
     const mDNS::rclass_t_ rclass,
     const mDNS::ttl_t_    ttl)
{
    if (0 == record._rclass)
      {
        record._rclass = rclass;
      }
    if ((0 == record._ttl) || (0 == ttl))
      {
        record._ttl = ttl;
      }
    record._rclass &= static_cast<mDNS::rclass_t_>(mDNS::kClassTypeIn | MDNS_CACHE_FLUSH);
    // Never flush PTR record
    if (mDNS::kRecordTypePTR == record._type)
    {
        record._rclass &= ~ static_cast<mDNS::rclass_t_>(MDNS_CACHE_FLUSH);
    }
}

static void *
mdns_htonl
    (void *         data,
     const uint32_t val)
{
    uint32_t    work_val(htonl(val));

    memcpy(data, &work_val, sizeof(work_val));
    return MDNS_POINTER_OFFSET(data, sizeof(work_val));
}

static void *
mdns_answer_add_record_header
    (const void *           buffer,
     const size_t           capacity,
     void *                 data,
     const mDNS::record_t & record,
     mDNS::string_table_t & string_table)
{
    data = mDNSPrivate::string_make(buffer, capacity, data, record._name._str, record._name._length, string_table);
    if (nullptr == data)
    {
        return nullptr;

    }
    size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));

    if (remain < (sizeof(record._type) + sizeof(record._rclass) + sizeof(record._ttl) + sizeof(mDNS::leng_t_)))
    {
#  if defined(mdns_plusplus_LogActivity)
        std::cerr << "mdns_answer_add_record_header exit: insufficient capacity\n";
#  endif /* defined(mdns_plusplus_LogActivity) */
        return nullptr;

    }
    data = mdns_htons(data, record._type);
    data = mdns_htons(data, record._rclass);
    data = mdns_htonl(data, record._ttl);
    data = mdns_htons(data, 0);  // Length, to be filled later
    return data;
}

static void *
mdns_answer_add_txt_record
    (const void *           buffer,
     const size_t           capacity,
     void *                 data,
     const mDNS::record_t * records,
     const size_t           record_count,
     const mDNS::rclass_t_  rclass,
     const mDNS::ttl_t_     ttl,
     mDNS::string_table_t & string_table)
{
    // Pointer to length of record to be filled at end
    void *       record_length(nullptr);
    const void * record_data(nullptr);
    size_t       remain;

    for (size_t irec(0); (nullptr != data) && (irec < record_count); ++irec)
    {
        mDNS::record_t    record;

        record.copy(records[irec]);
        if (record._type != mDNS::kRecordTypeTXT)
        {
            continue;

        }
        mdns_record_update_rclass_ttl(record, rclass, ttl);
        if (nullptr == record_data)
        {
            data = mdns_answer_add_record_header(buffer, capacity, data, record, string_table);
            if (nullptr == data)
            {
                return data;

            }
            record_length = MDNS_POINTER_OFFSET(data, - static_cast<int>(sizeof(mDNS::leng_t_)));
            record_data = data;
        }
        // TXT strings are unlikely to be shared, just make them raw. Also need one byte for
        // termination, thus the <= check
        size_t  string_length(record._data._txt._key._length + record._data._txt._value._length + 1);

        if (nullptr == data)
        {
            return nullptr;

        }
        remain = capacity - MDNS_POINTER_DIFF(data, buffer);
        if ((remain <= string_length) || (string_length > 0x3FFF))
        {
# if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::mdns_answer_add_txt_record exit: insufficient capacity\n";
# endif /* defined(mdns_plusplus_LogActivity) */
            return nullptr;

        }
        auto    strdata(reinterpret_cast<unsigned char *>(data));

        *strdata++ = static_cast<unsigned char>(string_length);
        memcpy(strdata, record._data._txt._key._str, record._data._txt._key._length);
        strdata += record._data._txt._key._length;
        *strdata++ = '=';
        memcpy(strdata, record._data._txt._value._str, record._data._txt._value._length);
        strdata += record._data._txt._value._length;
        data = strdata;
    }
    // Fill record length
    if (nullptr != record_data)
    {
        mdns_htons(record_length, static_cast<mDNS::leng_t_>(MDNS_POINTER_DIFF(data, record_data)));
    }
    return data;
}

static void *
mdns_answer_add_record
    (const void *           buffer,
     const size_t           capacity,
     void *                 data,
     const mDNS::record_t & record,
     mDNS::string_table_t & string_table)
{
    // TXT records will be coalesced into one record later
    if ((nullptr == data) || (mDNS::kRecordTypeTXT == record._type))
    {
        return data;

    }
    data = mdns_answer_add_record_header(buffer, capacity, data, record, string_table);
    if (nullptr == data)
    {
        return nullptr;

    }
    // Pointer to length of record to be filled at end
    auto            record_length(MDNS_POINTER_OFFSET(data, - static_cast<int>(sizeof(mDNS::leng_t_))));
    const auto  record_data(data);
    size_t          remain(capacity - MDNS_POINTER_DIFF(data, buffer));

    switch (record._type)
    {
        case mDNS::kRecordTypePTR:
            data = mDNSPrivate::string_make(buffer, capacity, data, record._data._ptr._name._str, record._data._ptr._name._length, string_table);
            break;

        case mDNS::kRecordTypeSRV:
            if (remain <= (sizeof(record._data._srv._priority) + sizeof(record._data._srv._weight) +
                                sizeof(record._data._srv._port)))
            {
#if defined(mdns_plusplus_LogActivity)
                std::cerr << "mDNS::mdns_answer_add_record exit: insufficient capacity for SRV record\n";
#endif /* defined(mdns_plusplus_LogActivity) */
                return nullptr;

            }
            data = mdns_htons(data, record._data._srv._priority);
            data = mdns_htons(data, record._data._srv._weight);
            data = mdns_htons(data, record._data._srv._port);
            data = mDNSPrivate::string_make(buffer, capacity, data, record._data._srv._name._str, record._data._srv._name._length, string_table);
            break;

        case mDNS::kRecordTypeA:
            if (remain < sizeof(record._data._a._addr.sin_addr.s_addr))
            {
#if defined(mdns_plusplus_LogActivity)
                std::cerr << "mDNS::mdns_answer_add_record exit: insufficient capacity for A record\n";
#endif /* defined(mdns_plusplus_LogActivity) */
                return nullptr;

            }
            memcpy(data, &record._data._a._addr.sin_addr.s_addr, sizeof(record._data._a._addr.sin_addr.s_addr));
            data = MDNS_POINTER_OFFSET(data, sizeof(record._data._a._addr.sin_addr.s_addr));
            break;

        case mDNS::kRecordTypeAAAA:
            if (remain < sizeof(record._data._aaaa._addr.sin6_addr))
            {
#if defined(mdns_plusplus_LogActivity)
                std::cerr << "mDNS::mdns_answer_add_record exit: insufficient capacity for AAAA record\n";
#endif /* defined(mdns_plusplus_LogActivity) */
                return nullptr;

            }
            memcpy(data, &record._data._aaaa._addr.sin6_addr, sizeof(record._data._aaaa._addr.sin6_addr));  // ipv6 address
            data = MDNS_POINTER_OFFSET(data, sizeof(record._data._aaaa._addr.sin6_addr));
            break;

        default:
            break;

    }
    if (nullptr == data)
    {
        return nullptr;

    }
    // Fill record length
    mdns_htons(record_length, static_cast<mDNS::leng_t_>(MDNS_POINTER_DIFF(data, record_data)));
    return data;
}

static bool
mdns_multicast_send
    (const int    sock,
     const void * buffer,
     const size_t size)
{
    struct sockaddr_storage addr_storage;
    struct sockaddr_in      addr;
    struct sockaddr_in6     addr6;
    auto                    saddr(reinterpret_cast<struct sockaddr *>(&addr_storage));
    socklen_t               saddrlen(sizeof(addr_storage));

    if (0 != getsockname(sock, saddr, &saddrlen))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mdns_multicast_send exit: getsockname() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    if (AF_INET6 == saddr->sa_family)
    {
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
#if defined(__APPLE__)
        addr6.sin6_len = sizeof(addr6);
#endif /* defined(__APPLE__) */
        addr6.sin6_addr.s6_addr[0] = 0xFF;
        addr6.sin6_addr.s6_addr[1] = 0x02;
        addr6.sin6_addr.s6_addr[15] = 0xFB;
        addr6.sin6_port = htons(static_cast<unsigned short>(MDNS_PORT));
        saddr = reinterpret_cast<struct sockaddr *>(&addr6);
        saddrlen = sizeof(addr6);
    }
    else
    {
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
#if defined(__APPLE__)
        addr.sin_len = sizeof(addr);
#endif /* defined(__APPLE__) */
        addr.sin_addr.s_addr = htonl((static_cast<uint32_t>(224U) << 24U) | static_cast<uint32_t>(251U));
        addr.sin_port = htons(static_cast<unsigned short>(MDNS_PORT));
        saddr = reinterpret_cast<struct sockaddr *>(&addr);
        saddrlen = sizeof(addr);
    }
    if (0 > sendto(sock, reinterpret_cast<const char *>(buffer), static_cast<mDNS::size_t_>(size), 0, saddr, saddrlen))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mdns_multicast_send exit: sendto() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    return true;
}

static bool
mdns_answer_multicast_rclass_ttl
    (const int              sock,
     void *                 buffer,
     const size_t           capacity,
     const mDNS::rclass_t_  rclass,
     const mDNS::record_t & answer,
     const mDNS::record_t * authority,
     const size_t           authority_count,
     const mDNS::record_t * additional,
     const size_t           additional_count,
     const mDNS::ttl_t_     ttl)
{
    if (capacity < (sizeof(mDNS::header_t) + 32 + 4))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::mdns_answer_multicast_rclass_ttl exit: insufficient capacity\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    // Basic answer structure
    auto    header(reinterpret_cast<mDNS::header_t *>(buffer));

    header->_queryId = 0;
    header->_flags = htons(0x8400);
    header->_questions = 0;
    header->_answerRrs = htons(1);
    header->_authorityRrs = htons(mdns_answer_get_record_count(authority, authority_count));
    header->_additionalRrs = htons(mdns_answer_get_record_count(additional, additional_count));
    mDNS::string_table_t    string_table = { { 0 }, 0, 0 };
    auto                    data(MDNS_POINTER_OFFSET(buffer, sizeof(mDNS::header_t)));
    // Fill in answer
    mDNS::record_t          record;

    record.copy(answer);
    mdns_record_update_rclass_ttl(record, rclass, ttl);
    data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    // Fill in authority records
    for (size_t irec(0); (nullptr != data) && (irec < authority_count); ++irec)
    {
        record.copy(authority[irec]);
        mdns_record_update_rclass_ttl(record, rclass, ttl);
        data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    }
    data = mdns_answer_add_txt_record(buffer, capacity, data, authority, authority_count, rclass, ttl, string_table);
    // Fill in additional records
    for (size_t irec(0); (nullptr != data) && (irec < additional_count); ++irec)
    {
        record.copy(additional[irec]);
        mdns_record_update_rclass_ttl(record, rclass, ttl);
        data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    }
    data = mdns_answer_add_txt_record(buffer, capacity, data, additional, additional_count, rclass, ttl, string_table);
    if (nullptr == data)
    {
        return false;

    }
    auto    tosend(MDNS_POINTER_DIFF(data, buffer));

    return mdns_multicast_send(sock, buffer, tosend);
}

static bool
mdns_answer_multicast_rclass
    (const int              sock,
     void *                 buffer,
     const size_t           capacity,
     const mDNS::rclass_t_  rclass,
     const mDNS::record_t & answer,
     const mDNS::record_t * authority,
     const size_t           authority_count,
     const mDNS::record_t * additional,
     const size_t           additional_count)
{
    return mdns_answer_multicast_rclass_ttl(sock, buffer, capacity, rclass, answer, authority, authority_count, additional,
                                             additional_count, 60);
}

bool
mDNS::announce_multicast
    (const int        sock,
     void *           buffer,
     const size_t     capacity,
     const record_t & answer,
     const record_t * authority,
     const size_t     authority_count,
     const record_t * additional,
     const size_t     additional_count)
{
    mDNS::rclass_t_ rclass(mDNS::kClassTypeIn | MDNS_CACHE_FLUSH);

    return mdns_answer_multicast_rclass(sock, buffer, capacity, rclass, answer, authority, authority_count, additional, additional_count);
}

bool
mDNS::discovery_send
    (const int sock)
{
    return mdns_multicast_send(sock, mdns_services_query, sizeof(mdns_services_query));
}

bool
mDNS::goodbye_multicast
    (const int        sock,
     void *           buffer,
     const size_t     capacity,
     const record_t & answer,
     const record_t * authority,
     const size_t     authority_count,
     const record_t * additional,
     const size_t     additional_count)
{
    mDNS::rclass_t_ rclass(mDNS::kClassTypeIn | MDNS_CACHE_FLUSH);

    return mdns_answer_multicast_rclass_ttl(sock, buffer, capacity, rclass, answer, authority, authority_count, additional,
                                             additional_count, 0);
}

mDNS::string_t
mDNS::make_string
    (const char * inString,
     const size_t inLength)
{
    string_t    result;

    if ((nullptr != inString) && (0 < inLength))
    {
        result._str = strndup(inString, inLength);
        result._length = inLength;
    }
    else
    {
        result.init();
    }
    return result;
}

mDNS::string_t
mDNS::make_string
    (const char * inString)
{
    string_t    result;

    if (nullptr == inString)
    {
        result.init();
    }
    else
    {
        result._str = strdup(inString);
        result._length = strlen(inString);
    }
    return result;
}

mDNS::string_t
mDNS::make_string
    (const string_t &   inString)
{
    string_t    result;

    result._str = strndup(inString._str, inString._length);
    result._length = inString._length;
    return result;
}

mDNS::string_t
mDNS::make_string
    (const std::string &    inString)
{
    mDNS::string_t  result;
    auto            length(inString.length());

    result._str = strndup(inString.c_str(), length);
    result._length = length;
    return result;
}

static void *
mdns_answer_add_question_unicast
    (const void *              buffer,
     const size_t              capacity,
     void *                    data,
     const mDNS::record_type_t record_type,
     const char *              name,
     const size_t              name_length,
     mDNS::string_table_t &    string_table)
{
    const mDNS::rclass_t_   rclass(MDNS_UNICAST_RESPONSE | mDNS::kClassTypeIn);

    data = mDNSPrivate::string_make(buffer, capacity, data, name, name_length, string_table);
    if (nullptr == data)
    {
        return nullptr;

    }
    size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));

    if (remain < (sizeof(record_type) + sizeof(rclass)))
    {
        return nullptr;

    }
    data = mdns_htons(data, record_type);
    data = mdns_htons(data, rclass);
    return data;
}

static void *
mdns_answer_add_question_unicast
    (const void *              buffer,
     const size_t              capacity,
     void *                    data,
     const mDNS::record_type_t record_type,
     const std::string &       name,
     mDNS::string_table_t &    string_table)
{
    const mDNS::rclass_t_   rclass(MDNS_UNICAST_RESPONSE | mDNS::kClassTypeIn);

    data = mDNSPrivate::string_make(buffer, capacity, data, name, string_table);
    if (nullptr == data)
    {
        return nullptr;

    }
    size_t  remain(capacity - MDNS_POINTER_DIFF(data, buffer));

    if (remain < (sizeof(record_type) + sizeof(rclass)))
    {
        return nullptr;

    }
    data = mdns_htons(data, record_type);
    data = mdns_htons(data, rclass);
    return data;
}

static bool
mdns_unicast_send
    (const int    sock,
     const void * address,
     const size_t address_size,
     const void * buffer,
     const size_t size)
{
    if (0 > sendto(sock, reinterpret_cast<const char *>(buffer), static_cast<mDNS::size_t_>(size), 0,
                   reinterpret_cast<const struct sockaddr *>(address), static_cast<socklen_t>(address_size)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mdns_unicast_send exit: sendto() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    return true;
}

bool
mDNS::query_answer_unicast
    (const int           sock,
     const void *        address,
     const size_t        address_size,
     void *              buffer,
     const size_t        capacity,
     const uint16_t      query_id,
     const record_type_t record_type,
     const char *        name,
     const size_t        name_length,
     const record_t &    answer,
     const record_t *    authority,
     const size_t        authority_count,
     const record_t *    additional,
     const size_t        additional_count)
{
    if (capacity < (sizeof(header_t) + 32 + 4))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_answer_unicast exit: insufficient capacity\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    mDNS::rclass_t_ rclass(MDNS_CACHE_FLUSH | mDNS::kClassTypeIn);
    mDNS::ttl_t_    ttl(10);
    // Basic answer structure
    auto            header(reinterpret_cast<header_t *>(buffer));

    header->_queryId = htons(query_id);
    header->_flags = htons(0x8400);
    header->_questions = htons(1);
    header->_answerRrs = htons(1);
    header->_authorityRrs = htons(mdns_answer_get_record_count(authority, authority_count));
    header->_additionalRrs = htons(mdns_answer_get_record_count(additional, additional_count));
    string_table_t  string_table = { { 0 }, 0, 0};
    auto            data(MDNS_POINTER_OFFSET(buffer, sizeof(header_t)));

    // Fill in question
    data = mdns_answer_add_question_unicast(buffer, capacity, data, record_type, name, name_length, string_table);
    // Fill in answer
    mDNS::record_t  record;

    record.copy(answer);
    record._rclass = rclass;
    record._ttl = ttl;
    data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    // Fill in authority records
    for (size_t irec(0); (nullptr != data) && (irec < authority_count); ++irec)
    {
        record.copy(authority[irec]);
        record._rclass = rclass;
        if (0 == record._ttl)
          {
            record._ttl = ttl;
          }
        data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    }
    data = mdns_answer_add_txt_record(buffer, capacity, data, authority, authority_count, rclass, ttl, string_table);
    // Fill in additional records
    for (size_t irec(0); (nullptr != data) && (irec < additional_count); ++irec)
    {
        record.copy(additional[irec]);
        record._rclass = rclass;
        if (0 == record._ttl)
          {
            record._ttl = ttl;
          }
        data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    }
    data = mdns_answer_add_txt_record(buffer, capacity, data, additional, additional_count, rclass, ttl, string_table);
    if (nullptr == data)
    {
        return false;

    }
    auto    tosend(MDNS_POINTER_DIFF(data, buffer));

    return mdns_unicast_send(sock, address, address_size, buffer, tosend);
}

bool
mDNS::query_answer_unicast
    (const int           sock,
     const void *        address,
     const size_t        address_size,
     void *              buffer,
     const size_t        capacity,
     const uint16_t      query_id,
     const record_type_t record_type,
     const std::string & name,
     const record_t &    answer,
     const record_t *    authority,
     const size_t        authority_count,
     const record_t *    additional,
     const size_t        additional_count)
{
    if (capacity < (sizeof(header_t) + 32 + 4))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_answer_unicast exit: insufficient capacity\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    mDNS::rclass_t_ rclass(MDNS_CACHE_FLUSH | mDNS::kClassTypeIn);
    mDNS::ttl_t_    ttl(10);
    // Basic answer structure
    auto            header(reinterpret_cast<header_t *>(buffer));

    header->_queryId = htons(query_id);
    header->_flags = htons(0x8400);
    header->_questions = htons(1);
    header->_answerRrs = htons(1);
    header->_authorityRrs = htons(mdns_answer_get_record_count(authority, authority_count));
    header->_additionalRrs = htons(mdns_answer_get_record_count(additional, additional_count));
    string_table_t  string_table = { { 0 }, 0, 0};
    auto            data(MDNS_POINTER_OFFSET(buffer, sizeof(header_t)));

    // Fill in question
    data = mdns_answer_add_question_unicast(buffer, capacity, data, record_type, name, string_table);
    // Fill in answer
    mDNS::record_t  record;

    record.copy(answer);
    record._rclass = rclass;
    record._ttl = ttl;
    data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    // Fill in authority records
    for (size_t irec(0); (nullptr != data) && (irec < authority_count); ++irec)
    {
        record.copy(authority[irec]);
        record._rclass = rclass;
        if (0 == record._ttl)
          {
            record._ttl = ttl;
          }
        data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    }
    data = mdns_answer_add_txt_record(buffer, capacity, data, authority, authority_count, rclass, ttl, string_table);
    // Fill in additional records
    for (size_t irec(0); (nullptr != data) && (irec < additional_count); ++irec)
    {
        record.copy(additional[irec]);
        record._rclass = rclass;
        if (0 == record._ttl)
          {
            record._ttl = ttl;
          }
        data = mdns_answer_add_record(buffer, capacity, data, record, string_table);
    }
    data = mdns_answer_add_txt_record(buffer, capacity, data, additional, additional_count, rclass, ttl, string_table);
    if (nullptr == data)
    {
        return false;

    }
    auto    tosend(MDNS_POINTER_DIFF(data, buffer));

    return mdns_unicast_send(sock, address, address_size, buffer, tosend);
}

bool
mDNS::query_answer_multicast
    (const int        sock,
     void *           buffer,
     const size_t     capacity,
     const record_t & answer,
     const record_t * authority,
     const size_t     authority_count,
     const record_t * additional,
     const size_t     additional_count)
{
    mDNS::rclass_t_ rclass(mDNS::kClassTypeIn);

    return mdns_answer_multicast_rclass(sock, buffer, capacity, rclass, answer, authority, authority_count, additional, additional_count);
}

void
mDNS::record_parse_a
    (const void *         buffer,
     const size_t         size,
     const size_t         offset,
     const size_t         length,
     struct sockaddr_in & addr)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::record_parse_a enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
#if defined(__APPLE__)
    addr.sin_len = sizeof(addr);
#endif /* defined(__APPLE__) */
    if ((size >= (offset + length)) && (sizeof(addr) == length))
    {
        memcpy(&addr.sin_addr.s_addr, MDNS_POINTER_OFFSET_CONST(buffer, offset), sizeof(addr));
    }
}

void
mDNS::record_parse_aaaa
    (const void *          buffer,
     const size_t          size,
     const size_t          offset,
     const size_t          length,
     struct sockaddr_in6 & addr)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::record_parse_aaaa enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
#if defined(__APPLE__)
    addr.sin6_len = sizeof(addr);
#endif /* defined(__APPLE__) */
    if ((size >= (offset + length)) && (sizeof(addr) == length))
    {
        memcpy(&addr.sin6_addr, MDNS_POINTER_OFFSET_CONST(buffer, offset), sizeof(addr));
    }
}

mDNS::string_t
mDNS::record_parse_ptr
    (const void * buffer,
     const size_t size,
     const size_t offset,
     const size_t length,
     char *       strbuffer,
     const size_t capacity)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::record_parse_ptr enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    // PTR record is just a string
    if ((size >= (offset + length)) && (length >= 2))
    {
        auto    work_offset(offset);

        return string_extract(buffer, size, work_offset, strbuffer, capacity);

    }
    return make_string(nullptr, 0);
}

mDNS::record_srv_t
mDNS::record_parse_srv
    (const void * buffer,
     const size_t size,
     const size_t offset,
     const size_t length,
     char *       strbuffer,
     const size_t capacity)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::record_parse_srv enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    record_srv_t srv;

    memset(reinterpret_cast<void *>(&srv), 0, sizeof(srv));
    // Read the service priority, weight, port number and the discovery name
    // SRV record format (http://www.ietf.org/rfc/rfc2782.txt):
    // 2 bytes network-order unsigned priority
    // 2 bytes network-order unsigned weight
    // 2 bytes network-order unsigned port
    // string: discovery (domain) name, minimum 2 bytes when compressed
    if ((size >= (offset + length)) &&
            ((sizeof(srv._priority) + sizeof(srv._weight) + sizeof(srv._port) + sizeof(mDNS::leng_t_)) <= length))
    {
        auto    recorddata(reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET_CONST(buffer, offset)));

        srv._priority = mdns_ntohs(recorddata++);
        srv._weight = mdns_ntohs(recorddata++);
        srv._port = mdns_ntohs(recorddata++);
        size_t  work_offset(offset + (sizeof(srv._priority) + sizeof(srv._weight) + sizeof(srv._port)));

        srv._name = string_extract(buffer, size, work_offset, strbuffer, capacity);
    }
    return srv;
}

size_t
mDNS::record_parse_txt
    (const void *   buffer,
     const size_t   size,
     const size_t   offset,
     const size_t   length,
     record_txt_t * records,
     const size_t   capacity)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::record_parse_txt enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    auto    work_offset(offset);
    size_t  parsed(0);
    size_t  end(work_offset + length);

    if (size < end)
    {
        end = size;
    }
    while ((work_offset < end) && (parsed < capacity))
    {
        auto    strdata(reinterpret_cast<const char *>(MDNS_POINTER_OFFSET_CONST(buffer, work_offset)) + 1);
        size_t  sublength(*reinterpret_cast<const unsigned char *>(strdata));

        work_offset += sublength + 1;
        size_t  separator(0);

        for (size_t cc(0); cc < sublength; ++cc)
        {
            // DNS-SD TXT record keys MUST be printable US-ASCII, [0x20, 0x7E]
            if ((strdata[cc] < 0x20) || (strdata[cc] > 0x7E))
            {
                break;

            }
            if ('=' == strdata[cc])
            {
                separator = cc;
                break;

            }
        }
        if (0 == separator)
        {
            continue;

        }
        if (separator < sublength)
        {
            records[parsed]._key = make_string(strdata, separator);
            records[parsed]._value = make_string(strdata + separator + 1, sublength - (separator + 1));
        }
        else
        {
            records[parsed]._key = make_string(strdata, sublength);
            records[parsed]._value = make_string("");
        }
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::record_parse_txt key = '" << string_to_std_string(records[parsed]._key) <<
                        "', value = '" << string_to_std_string(records[parsed]._value) << "'\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        ++parsed;
    }
    return parsed;
}

size_t
mDNS::query_recv
    (const int          sock,
     void *             buffer,
     const size_t       capacity,
     record_callback_fn callback,
     void *             user_data,
     const int          only_query_id)
{
    struct sockaddr_in6 addr;
    auto                saddr(reinterpret_cast<struct sockaddr &>(addr));
    socklen_t           addrlen(sizeof(addr));

    memset(&addr, 0, sizeof(addr));
#if defined(__APPLE__)
    saddr.sa_len = sizeof(addr);
#endif /* defined(__APPLE__) */
    mDNS::ssize_t_ ret(recvfrom(sock, reinterpret_cast<char *>(buffer), static_cast<mDNS::size_t_>(capacity), 0,
                                  &saddr, &addrlen));

    if (0 >= ret)
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_recv exit: recvfrom() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return 0;

    }
    auto        data_size(static_cast<size_t>(ret));
    auto        data(reinterpret_cast<const uint16_t *>(buffer));
    uint16_t    query_id(mdns_ntohs(data++));
    uint16_t    flags(mdns_ntohs(data++));

    /* flags not used, skip */
    MDNS_UNUSED_VAR_(flags);
    count_t_ questions(mdns_ntohs(data++));
    count_t_ answer_rrs(mdns_ntohs(data++));
    count_t_ authority_rrs(mdns_ntohs(data++));
    count_t_ additional_rrs(mdns_ntohs(data++));

    if ((only_query_id > 0) && (query_id != only_query_id))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_recv exit: wrong reply\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return 0;  // Not a reply to the wanted one-shot query

    }
    if (questions > 1)
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_recv exit: too many questions\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return 0;

    }
    // Skip questions part
    for (int ii(0); ii < questions; ++ii)
    {
        auto    ofs(MDNS_POINTER_DIFF(data, buffer));

        if (! mDNSPrivate::string_skip(buffer, data_size, ofs))
        {
            return 0;

        }
        data = reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET_CONST(buffer, ofs));
        mDNS::rtype_t_  rtype(mdns_ntohs(data++));
        mDNS::rclass_t_ rclass(mdns_ntohs(data++));

        /* Record type and class not used, skip */
        MDNS_UNUSED_VAR_(rtype);
        MDNS_UNUSED_VAR_(rclass);
    }
    size_t  total_records(0);
    auto    offset(MDNS_POINTER_DIFF(data, buffer));
    auto    records(mdns_records_parse(sock, saddr, addrlen, buffer, data_size, offset, kEntryTypeAnswer, query_id, answer_rrs,
                                        callback, user_data));

    total_records += records;
    if (records != static_cast<size_t>(answer_rrs))
    {
        return total_records;

    }
    records = mdns_records_parse(sock, saddr, addrlen, buffer, data_size, offset, kEntryTypeAuthority, query_id, authority_rrs,
                                 callback, user_data);
    total_records += records;
    if (records != static_cast<size_t>(authority_rrs))
    {
        return total_records;

    }
    records = mdns_records_parse(sock, saddr, addrlen, buffer, data_size, offset, kEntryTypeAdditional, query_id, additional_rrs,
                                 callback, user_data);
    total_records += records;
    if (records != static_cast<size_t>(additional_rrs))
    {
        return total_records;

    }
    return total_records;
}

int
mDNS::query_send
    (const int           sock,
     const record_type_t type,
     const char *        name,
     const size_t        length,
     void *              buffer,
     const size_t        capacity,
     const uint16_t      query_id)
{
    if (capacity < (17 + length))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_send exit: insufficient capacity\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return -1;

    }
    // Ask for a unicast response since it's a one-shot query
    mDNS::rclass_t_         rclass(mDNS::kClassTypeIn | MDNS_UNICAST_RESPONSE);
    struct sockaddr_storage addr_storage;
    auto                    saddr(reinterpret_cast<struct sockaddr &>(addr_storage));
    socklen_t               saddrlen(sizeof(addr_storage));

    if (0 == getsockname(sock, &saddr, &saddrlen))
    {
        if ((AF_INET == saddr.sa_family) &&
            (MDNS_PORT == ntohs(reinterpret_cast<struct sockaddr_in &>(saddr).sin_port)))
        {
            rclass &= ~MDNS_UNICAST_RESPONSE;
        }
        else
        {
            if ((AF_INET6 == saddr.sa_family) &&
                (MDNS_PORT == ntohs(reinterpret_cast<struct sockaddr_in6 &>(saddr).sin6_port)))
            {
                rclass &= ~MDNS_UNICAST_RESPONSE;
            }
        }
    }
    auto    header(reinterpret_cast<header_t *>(buffer));

    // Query ID
    header->_queryId = htons(query_id);
    // Flags
    header->_flags = 0;
    // Questions
    header->_questions = htons(1);
    // No answer, authority or additional RRs
    header->_answerRrs = header->_authorityRrs = header->_additionalRrs = 0;
    // Fill in question
    // Name string
    auto    data(MDNS_POINTER_OFFSET(buffer, sizeof(header_t)));

    data = mDNSPrivate::string_make(buffer, capacity, data, name, length);
    if (nullptr == data)
    {
        return -1;

    }
    // Record type
    data = mdns_htons(data, type);
    //! Optional unicast response based on local port, class IN
    data = mdns_htons(data, rclass);
    auto    tosend(MDNS_POINTER_DIFF(data, buffer));

    if (! mdns_multicast_send(sock, buffer, static_cast<size_t>(tosend)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_send exit: mdns_multicase_send() failure\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return -1;

    }
    return query_id;
}

int
mDNS::query_send
    (const int           sock,
     const record_type_t type,
     const std::string & name,
     void *              buffer,
     const size_t        capacity,
     const uint16_t      query_id)
{
    auto    length(name.length());

    if (capacity < (17 + length))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_send exit: insufficient capacity\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return -1;

    }
    // Ask for a unicast response since it's a one-shot query
    mDNS::rclass_t_         rclass(mDNS::kClassTypeIn | MDNS_UNICAST_RESPONSE);
    struct sockaddr_storage addr_storage;
    auto                    saddr(reinterpret_cast<struct sockaddr &>(addr_storage));
    socklen_t               saddrlen(sizeof(addr_storage));

    if (0 == getsockname(sock, &saddr, &saddrlen))
    {
        if ((AF_INET == saddr.sa_family) &&
            (MDNS_PORT == ntohs(reinterpret_cast<struct sockaddr_in &>(saddr).sin_port)))
        {
            rclass &= ~MDNS_UNICAST_RESPONSE;
        }
        else
        {
            if ((AF_INET6 == saddr.sa_family) &&
                (MDNS_PORT == ntohs(reinterpret_cast<struct sockaddr_in6 &>(saddr).sin6_port)))
            {
                rclass &= ~MDNS_UNICAST_RESPONSE;
            }
        }
    }
    auto    header(reinterpret_cast<header_t *>(buffer));

    // Query ID
    header->_queryId = htons(query_id);
    // Flags
    header->_flags = 0;
    // Questions
    header->_questions = htons(1);
    // No answer, authority or additional RRs
    header->_answerRrs = header->_authorityRrs = header->_additionalRrs = 0;
    // Fill in question
    // Name string
    auto    data(MDNS_POINTER_OFFSET(buffer, sizeof(header_t)));

    data = mDNSPrivate::string_make(buffer, capacity, data, name);
    if (nullptr == data)
    {
        return -1;

    }
    // Record type
    data = mdns_htons(data, type);
    //! Optional unicast response based on local port, class IN
    data = mdns_htons(data, rclass);
    auto    tosend(MDNS_POINTER_DIFF(data, buffer));

    if (! mdns_multicast_send(sock, buffer, static_cast<size_t>(tosend)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::query_send exit: mdns_multicase_send() failure\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return -1;

    }
    return query_id;
}

void
mDNS::release_string
    (mDNS::string_t &   inString)
{
    delete inString._str;
    inString.init();
}

void
mDNS::socket_close
    (const int sock)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_close enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
#if defined(_WIN32)
    closesocket(sock);
#else /* not defined(_WIN32) */
    close(sock);
#endif /* not defined(_WIN32) */
}

size_t
mDNS::socket_listen
    (const int          sock,
     void *             buffer,
     const size_t       capacity,
     record_callback_fn callback,
     void *             user_data)
{
    struct sockaddr_in6 addr;
    auto                saddr(reinterpret_cast<struct sockaddr &>(addr));
    socklen_t           addrlen(sizeof(addr));

    memset(&addr, 0, sizeof(addr));
#if defined(__APPLE__)
    saddr.sa_len = sizeof(addr);
#endif /* defined(__APPLE__) */
    mDNS::ssize_t_ ret(recvfrom(sock, reinterpret_cast<char *>(buffer), static_cast<mDNS::size_t_>(capacity), 0, &saddr, &addrlen));

    if (0 >= ret)
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_listen exit: recvfrom() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return 0;

    }
    auto        data_size(static_cast<size_t>(ret));
    auto        data(reinterpret_cast<const uint16_t *>(buffer));
    uint16_t    query_id(mdns_ntohs(data++));
    uint16_t    flags(mdns_ntohs(data++));
    count_t_    questions(mdns_ntohs(data++));

    // This data is unused at the moment, skip
    count_t_ answer_rrs(mdns_ntohs(data++));
    count_t_ authority_rrs(mdns_ntohs(data++));
    count_t_ additional_rrs(mdns_ntohs(data++));

    MDNS_UNUSED_VAR_(answer_rrs);
    MDNS_UNUSED_VAR_(authority_rrs);
    MDNS_UNUSED_VAR_(additional_rrs);
    size_t parsed(0);

    for (int iquestion(0); iquestion < questions; ++iquestion)
    {
        auto    question_offset(MDNS_POINTER_DIFF(data, buffer));
        auto    offset(question_offset);
        size_t  verify_ofs(12);
        auto    dns_sd(false);

        if (mDNSPrivate::string_equal(buffer, data_size, offset, mdns_services_query, sizeof(mdns_services_query), verify_ofs))
        {
            dns_sd = true;
        }
        else
        {
            offset = question_offset;
            if (! mDNSPrivate::string_skip(buffer, data_size, offset))
            {
                break;

            }
        }
        size_t length(offset - question_offset);

        data = reinterpret_cast<const uint16_t *>(MDNS_POINTER_OFFSET_CONST(buffer, offset));
        mDNS::rtype_t_  rtype(mdns_ntohs(data++));
        mDNS::rclass_t_ rclass(mdns_ntohs(data++));
        mDNS::rclass_t_ class_without_flushbit(rclass & ~MDNS_CACHE_FLUSH);

        // Make sure we get a question of class IN
        if ((kClassTypeIn != class_without_flushbit) && (kClassTypeAny != class_without_flushbit))
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::socket_listen exit: wrong class for question\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            break;

        }
        if (dns_sd && (0 != flags))
        {
            continue;

        }
        ++parsed;
        if ((nullptr != callback) &&
            (! callback(sock, saddr, addrlen, kEntryTypeQuestion, query_id, rtype, rclass, 0, buffer, data_size, question_offset,
                        length, question_offset, length, user_data)))
        {
#if defined(mdns_plusplus_LogActivity)
            std::cerr << "mDNS::socket_listen exit: callback() failure\n";
#endif /* defined(mdns_plusplus_LogActivity) */
            break;

        }
    }
    return parsed;
}

int
mDNS::socket_open_ipv4
    (const struct sockaddr_in & saddr)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_open_ipv4 enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    auto    sock(static_cast<int>(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)));

    if (0 <= sock)
    {
        if (! mDNS::socket_setup_ipv4(sock, saddr))
        {
            mDNS::socket_close(sock);
            sock = -1;
        }
    }
    else
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv4: socket() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    }
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_open_ipv4 exit --> " << sock << "\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    return sock;
}

int
mDNS::socket_open_ipv6
    (const struct sockaddr_in6 & saddr)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_open_ipv6 enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    auto    sock(static_cast<int>(socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)));

    if (sock >= 0)
    {
        if (! mDNS::socket_setup_ipv6(sock, saddr))
        {
            mDNS::socket_close(sock);
            sock = -1;
        }
    }
    else
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6: socket() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    }
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_open_ipv6 exit --> " << sock << "\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    return sock;
}

bool
mDNS::socket_setup_ipv4
    (const int                  sock,
     const struct sockaddr_in & saddr)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_setup_ipv4 enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    unsigned char  ttl(1);
    unsigned char  loopback(1);
    unsigned int   reuseaddr(1);
    struct ip_mreq req;

    if (0 != setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuseaddr), sizeof(reuseaddr)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv4 exit: setsockopt(SO_REUSEADDR) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#if defined(SO_REUSEPORT)
    if (0 != setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char *>(&reuseaddr), sizeof(reuseaddr)))
    {
# if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv4 exit: setsockopt(SO_REUSEPORT) failure [" << strerror(errno) << "]\n";
# endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#endif /* defined(SO_REUSEPORT) */
    if (0 != setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char *>(&ttl), sizeof(ttl)))
    {
#if defined(mdns_plusplus_LogActivity)
       std::cerr << "mDNS::socket_setup_ipv4 exit: setsockopt(IP_MULTICAST_TTL) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
       return false;

    }
    if (0 != setsockopt(sock, IPPROTO_IP, IP_MULTICAST_LOOP, reinterpret_cast<const char *>(&loopback), sizeof(loopback)))
    {
#if defined(mdns_plusplus_LogActivity)
       std::cerr << "mDNS::socket_setup_ipv4 exit: setsockopt(IP_MULTICAST_LOOP) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
       return false;

    }
    memset(&req, 0, sizeof(req));
    req.imr_multiaddr.s_addr = htonl((static_cast<uint32_t>(224U) << 24U) | static_cast<uint32_t>(251U));
    req.imr_interface = saddr.sin_addr;
    if (0 != setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<char *>(&req), sizeof(req)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv4 exit: setsockopt(IP_ADD_MEMBERSHIP) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    struct sockaddr_in sock_addr;

    memcpy(&sock_addr, &saddr, sizeof(sock_addr));
    if (0 != setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, reinterpret_cast<const char *>(&sock_addr.sin_addr),
                        sizeof(sock_addr.sin_addr)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv4 exit: setsockopt(IP_MULTICAST_IF) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#if (! defined(_WIN32))
    sock_addr.sin_addr.s_addr = INADDR_ANY;
#endif /* not defined(_WIN32) */
    if (0 != ::bind(sock, reinterpret_cast<struct sockaddr *>(&sock_addr), sizeof(sock_addr)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv4 exit: ::bind() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#if defined(_WIN32)
    unsigned long   param(1);

    ioctlsocket(sock, FIONBIO, &param);
#else /* not defined(_WIN32) */
    const int   flags(fcntl(sock, F_GETFL, 0));

    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif /* not defined(_WIN32) */
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_setup_ipv4 exit\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    return true;
}

bool
mDNS::socket_setup_ipv6
    (const int                   sock,
     const struct sockaddr_in6 & saddr)
{
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_setup_ipv6 enter\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    int              hops(1);
    unsigned int     loopback(1);
    unsigned int     reuseaddr(1);
    struct ipv6_mreq req;

    if (0 != setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuseaddr), sizeof(reuseaddr)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: setsockopt(SO_REUSEADDR) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#if defined(SO_REUSEPORT)
    if (0 != setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char *>(&reuseaddr), sizeof(reuseaddr)))
    {
# if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: setsockopt(SO_REUSEPORT) failure [" << strerror(errno) << "]\n";
# endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#endif /* defined(SO_REUSEPORT) */
    if (0 != setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, reinterpret_cast<const char *>(&hops), sizeof(hops)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: setsockopt(IPV6_MULTICAST_HOPS) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    if (0 != setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, reinterpret_cast<const char *>(&loopback), sizeof(loopback)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: setsockopt(IPV6_MULTICAST_LOOP) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    memset(&req, 0, sizeof(req));
    req.ipv6mr_multiaddr.s6_addr[0] = 0xFF;
    req.ipv6mr_multiaddr.s6_addr[1] = 0x02;
    req.ipv6mr_multiaddr.s6_addr[15] = 0xFB;
    if (0 != setsockopt(sock, IPPROTO_IPV6, IPV6_JOIN_GROUP, reinterpret_cast<char *>(&req), sizeof(req)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: setsockopt(IPV6_JOIN_GROUP) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
    struct sockaddr_in6 sock_addr;

    memcpy(&sock_addr, &saddr, sizeof(sock_addr));
    unsigned int ifindex(0);

    if (0 != setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_IF, reinterpret_cast<const char *>(&ifindex), sizeof(ifindex)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: setsockopt(IPV6_MULTICAST_IF) failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#if (! defined(_WIN32))
    sock_addr.sin6_addr = in6addr_any;
#endif /* not defined(_WIN32) */
    if (0 != ::bind(sock, reinterpret_cast<struct sockaddr *>(&sock_addr), sizeof(sock_addr)))
    {
#if defined(mdns_plusplus_LogActivity)
        std::cerr << "mDNS::socket_setup_ipv6 exit: ::bind() failure [" << strerror(errno) << "]\n";
#endif /* defined(mdns_plusplus_LogActivity) */
        return false;

    }
#if defined(_WIN32)
    unsigned long param(1);

    ioctlsocket(sock, FIONBIO, &param);
#else /* not defined(_WIN32) */
    const int flags(fcntl(sock, F_GETFL, 0));

    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif /* not defined(_WIN32) */
#if defined(mdns_plusplus_LogActivity)
    std::cerr << "mDNS::socket_setup_ipv6 exit\n";
#endif /* defined(mdns_plusplus_LogActivity) */
    return true;
}

mDNS::string_t
mDNS::string_extract
    (const void * buffer,
     const size_t size,
     size_t &     offset,
     char *       str,
     const size_t capacity)
{
    auto            cur(offset);
    size_t          end(MDNS_INVALID_POS);
    string_pair_t   substr;
    auto            dst(str);
    unsigned int    counter(0);
    auto            remain(capacity);

    do
    {
        substr = mdns_get_next_substring(buffer, size, cur);
        if ((MDNS_INVALID_POS == substr._offset) || (MDNS_MAX_SUBSTRINGS < counter++))
        {
            return make_string(str, 0);

        }
        if (substr._ref && (MDNS_INVALID_POS == end))
        {
            end = cur + sizeof(uint16_t);
        }
        if (0 != substr._length)
        {
            size_t  to_copy((substr._length < remain) ? substr._length : remain);

            memcpy(dst, reinterpret_cast<const char *>(buffer) + substr._offset, to_copy);
            dst += to_copy;
            remain -= to_copy;
            if (0 != remain)
            {
                *dst++ = '.';
                --remain;
            }
        }
        cur = substr._offset + substr._length;
    }
    while (0 < substr._length);
    if (MDNS_INVALID_POS == end)
    {
        end = cur + 1;
    }
    offset = end;
    return make_string(str, capacity - remain);
}

std::string
mDNS::string_to_std_string
    (const mDNS::string_t & inString)
{
    std::string outString(inString._str);

    outString.resize(inString._length);
    return outString;
}

//# if defined(__APPLE__)
//#  pragma clang diagnostic push
//#  pragma clang diagnostic ignored "-Wunused-function"
//# endif // defined(__APPLE__)


//# if defined(__APPLE__)
//#  pragma clang diagnostic pop
//# endif // defined(__APPLE__)
